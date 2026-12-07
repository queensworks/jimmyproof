import Spec.Net

namespace Spec

inductive Protocol  | tcp | udp | icmp | other deriving DecidableEq, Repr
inductive Iface     | eth0 | tun0 | lo         deriving DecidableEq, Repr
inductive ConnState | new | estRel | invalid   deriving DecidableEq, Repr
inductive Verdict   | accept | drop            deriving DecidableEq, Repr

instance : ToString Iface where
  toString | .eth0 => "eth0" | .tun0 => "tun0" | .lo => "lo"

structure Packet where
  iif     : Iface
  oif     : Iface
  srcIp   : Ipv4
  dstIp   : Ipv4
  proto   : Protocol
  dstPort : UInt16
  state   : ConnState
  deriving DecidableEq, Repr

inductive NftRule where
  | acceptIif (iif : Iface)
  | acceptEstRel
  | dropInvalid
  | acceptUdp (iif : Iface) (port : UInt16)
  | dropEgressFrom (iif : Iface) (cidrs : List Cidr)
  | dropHairpin (iface : Iface)
  | clampTcpMss (mss : UInt16)
  | acceptFwd (iif oif : Iface) (srcCidr : Cidr)
  | acceptReturn (iif oif : Iface) (dstCidr : Cidr)
  | dropDst (cidr : Cidr)
  | dropAll
  deriving DecidableEq, Repr

@[simp] def evalChainWith (defaultVerdict : Verdict) (rules : List NftRule) (p : Packet) : Verdict :=
  match rules with
  | [] => defaultVerdict
  | r :: rs =>
    match r with
    | .acceptIif i          => if p.iif == i then .accept else evalChainWith defaultVerdict rs p
    | .acceptEstRel         => if p.state == .estRel then .accept else evalChainWith defaultVerdict rs p
    | .dropInvalid          => if p.state == .invalid then .drop else evalChainWith defaultVerdict rs p
    | .acceptUdp i port     => if p.iif == i && p.proto == .udp && p.dstPort == port then .accept else evalChainWith defaultVerdict rs p
    | .dropEgressFrom i cs  => if p.iif == i && cs.any (p.dstIp.inCidr ·) then .drop else evalChainWith defaultVerdict rs p
    | .dropHairpin i        => if p.iif == i && p.oif == i then .drop else evalChainWith defaultVerdict rs p
    | .clampTcpMss _        => evalChainWith defaultVerdict rs p
    | .acceptFwd i o src    => if p.iif == i && p.oif == o && p.srcIp.inCidr src then .accept else evalChainWith defaultVerdict rs p
    | .acceptReturn i o dst => if p.iif == i && p.oif == o && p.state == .estRel && p.dstIp.inCidr dst then .accept else evalChainWith defaultVerdict rs p
    | .dropDst c            => if p.dstIp.inCidr c then .drop else evalChainWith defaultVerdict rs p
    | .dropAll              => .drop

def evalChain (rules : List NftRule) (p : Packet) : Verdict := evalChainWith .drop rules p
def evalOutputChain (rules : List NftRule) (p : Packet) : Verdict := evalChainWith .accept rules p

def renderNftRule : NftRule → String
  | .acceptIif i          => s!"        iifname \"{i}\" accept"
  | .acceptEstRel         => "        ct state established,related accept"
  | .dropInvalid          => "        ct state invalid drop"
  | .acceptUdp i port     => s!"        iifname \"{i}\" udp dport {port} accept"
  | .dropEgressFrom i cs  =>
      let joined := String.intercalate ", " (cs.map toString)
      s!"        iifname \"{i}\" ip daddr \{ {joined} } drop"
  | .dropHairpin i        => s!"        iifname \"{i}\" oifname \"{i}\" drop"
  | .clampTcpMss mss      => s!"        tcp flags & (syn | rst) == syn tcp option maxseg size > {mss} tcp option maxseg size set {mss}"
  | .acceptFwd i o src    => s!"        iifname \"{i}\" oifname \"{o}\" ip saddr {src} accept"
  | .acceptReturn i o dst => s!"        iifname \"{i}\" oifname \"{o}\" ct state established,related ip daddr {dst} accept"
  | .dropDst c            => s!"        ip daddr {c} drop"
  | .dropAll              => "        drop"

def inputChainAST : List NftRule :=
  [ .acceptIif .lo
  , .dropInvalid
  , .acceptEstRel
  , .acceptUdp .eth0 vpnPort
  , .dropAll
  ]

def forwardChainAST : List NftRule :=
  [ .dropInvalid
  , .dropEgressFrom .tun0 forbiddenEgressCidrs
  , .dropHairpin .tun0
  , .clampTcpMss tcpMssClamp
  , .acceptReturn .eth0 .tun0 vpnSubnet
  , .acceptFwd .tun0 .eth0 vpnSubnet
  , .dropAll
  ]

def outputChainAST : List NftRule :=
  [ .dropDst ⟨⟨169, 254, 0, 0⟩, 16⟩
  ]

def renderNftables : String :=
  let inLines  := String.intercalate "\n" (inputChainAST.map renderNftRule)
  let fwdLines := String.intercalate "\n" (forwardChainAST.map renderNftRule)
  let outLines := String.intercalate "\n" (outputChainAST.map renderNftRule)
  s!"#!/usr/sbin/nft -f
# Generated from Spec.Firewall AST (Lean 4). DO NOT EDIT.
flush ruleset
table inet jimmyproof \{
    chain input \{
        type filter hook input priority 0; policy drop;
{inLines}
    }
    chain forward \{
        type filter hook forward priority 0; policy drop;
{fwdLines}
    }
    chain output \{
        type filter hook output priority 0; policy accept;
{outLines}
    }
}
table ip jimmyproof_nat \{
    chain postrouting \{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr {vpnSubnet} oifname \"eth0\" masquerade
    }
}
"

/-! ### Safety, Liveness & Ordering Theorems -/

theorem eth0_ingress_exclusive (p : Packet) (hNotLo : p.iif ≠ .lo) (hNew : p.state = .new) :
    evalChain inputChainAST p = .accept ↔ (p.iif = .eth0 ∧ p.proto = .udp ∧ p.dstPort = vpnPort) := by
  cases hIf : p.iif
  · cases hPr : p.proto <;> simp [inputChainAST, evalChain, hIf, hPr, hNew]
  · simp [inputChainAST, evalChain, hIf, hNew]
  · exact absurd hIf hNotLo

theorem no_tcp_or_ssh_ever (p : Packet) (hNotLo : p.iif ≠ .lo) (hNew : p.state = .new) (hTcp : p.proto = .tcp) :
    evalChain inputChainAST p = .drop := by
  cases hIf : p.iif
  · simp [inputChainAST, evalChain, hIf, hNew, hTcp]
  · simp [inputChainAST, evalChain, hIf, hNew, hTcp]
  · exact absurd hIf hNotLo

theorem tun0_cannot_hit_server_input (p : Packet) (hTun : p.iif = .tun0) (hNew : p.state = .new) :
    evalChain inputChainAST p = .drop := by
  simp [inputChainAST, evalChain, hTun, hNew]

theorem forbidden_egress_dropped (p : Packet) (hTun : p.iif = .tun0) (hForb : p.dstIp.isForbiddenEgress = true) :
    evalChain forwardChainAST p = .drop := by
  unfold Ipv4.isForbiddenEgress at hForb
  cases hSt : p.state <;> simp [forwardChainAST, evalChain, hTun, hSt, hForb]

theorem do_imds_unreachable (p : Packet) (hTun : p.iif = .tun0) (hImds : p.dstIp = ⟨169, 254, 169, 254⟩) :
    evalChain forwardChainAST p = .drop :=
  forbidden_egress_dropped p hTun (by simp [hImds, Ipv4.isForbiddenEgress, forbiddenEgressCidrs, Ipv4.inCidr])

theorem server_output_blocks_imds (p : Packet) (hImds : p.dstIp = ⟨169, 254, 169, 254⟩) :
    evalOutputChain outputChainAST p = .drop := by
  simp [outputChainAST, evalOutputChain, hImds, Ipv4.inCidr]

theorem no_peer_hairpinning (p : Packet) (hIn : p.iif = .tun0) (hOut : p.oif = .tun0) :
    evalChain forwardChainAST p = .drop := by
  cases hSt : p.state <;> by_cases hF : forbiddenEgressCidrs.any (p.dstIp.inCidr ·) = true <;>
    simp [forwardChainAST, evalChain, hSt, hIn, hOut, hF]

/-- Liveness 1: Valid VPN client egress to ANY non-forbidden public IP (e.g. Quad9 9.9.9.9) IS ACCEPTED! -/
theorem valid_public_egress_accepted (p : Packet)
    (hIn : p.iif = .tun0) (hOut : p.oif = .eth0) (hNew : p.state = .new)
    (hSrc : p.srcIp.inCidr vpnSubnet = true) (hPub : p.dstIp.isForbiddenEgress = false) :
    evalChain forwardChainAST p = .accept := by
  unfold Ipv4.isForbiddenEgress at hPub
  simp [forwardChainAST, evalChain, hIn, hOut, hNew, hSrc, hPub]

/-- Liveness 2: Valid internet return traffic (`eth0 -> tun0`, `estRel`, `dstIp ∈ vpnSubnet`) IS ACCEPTED! -/
theorem valid_return_traffic_accepted (p : Packet)
    (hIn : p.iif = .eth0) (hOut : p.oif = .tun0) (hEst : p.state = .estRel)
    (hDst : p.dstIp.inCidr vpnSubnet = true) :
    evalChain forwardChainAST p = .accept := by
  simp [forwardChainAST, evalChain, hIn, hOut, hEst, hDst]

theorem invalid_dropped_before_est_rel :
    inputChainAST.idxOf .dropInvalid < inputChainAST.idxOf .acceptEstRel := by decide

theorem mss_clamped_before_return :
    forwardChainAST.idxOf (.clampTcpMss tcpMssClamp) <
    forwardChainAST.idxOf (.acceptReturn .eth0 .tun0 vpnSubnet) := by decide

end Spec
