namespace Spec

structure Ipv4 where
  a : UInt8
  b : UInt8
  c : UInt8
  d : UInt8
  deriving DecidableEq, Repr

instance : ToString Ipv4 where toString ip := s!"{ip.a}.{ip.b}.{ip.c}.{ip.d}"

structure Cidr where
  net  : Ipv4
  bits : UInt8
  deriving DecidableEq, Repr

instance : ToString Cidr where toString c := s!"{c.net}/{c.bits}"

def Ipv4.inCidr (ip : Ipv4) (c : Cidr) : Bool :=
  match c.bits with
  | 32 => ip == c.net
  | 24 => ip.a == c.net.a && ip.b == c.net.b && ip.c == c.net.c
  | 16 => ip.a == c.net.a && ip.b == c.net.b
  | 12 => ip.a == c.net.a && (ip.b &&& 0xF0) == (c.net.b &&& 0xF0)
  | 10 => ip.a == c.net.a && (ip.b &&& 0xC0) == (c.net.b &&& 0xC0)
  | 8  => ip.a == c.net.a
  | 4  => (ip.a &&& 0xF0) == (c.net.a &&& 0xF0)
  | _  => false

/-- Single-source network constants emitted to nftables, Rust, and Swift. -/
def vpnPort         : UInt16 := 443
def minTunnelMtu    : Nat    := 576
def maxTunnelMtu    : Nat    := 1152
def tcpMssClamp     : UInt16 := 1112
def vpnSubnet       : Cidr   := { net := ⟨10, 66, 0, 0⟩, bits := 24 }
def serverVpnIp     : Ipv4   := ⟨10, 66, 0, 1⟩
def quad9DotIp      : Ipv4   := ⟨9, 9, 9, 9⟩
def quad9DotSni     : String := "dns.quad9.net"
def ipv6Sinkhole    : String := "fd00:6a70::2"

/-- Disjoint forbidden egress CIDRs (IMDS/link-local, loopback, unspecified, RFC 1918/DO VPC, CGNAT, multicast, reserved). -/
def forbiddenEgressCidrs : List Cidr :=
  [ { net := ⟨169, 254, 0, 0⟩, bits := 16 }
  , { net := ⟨127, 0, 0, 0⟩,   bits := 8  }
  , { net := ⟨0, 0, 0, 0⟩,     bits := 8  }
  , { net := ⟨10, 0, 0, 0⟩,    bits := 8  }
  , { net := ⟨172, 16, 0, 0⟩,  bits := 12 }
  , { net := ⟨192, 168, 0, 0⟩, bits := 16 }
  , { net := ⟨100, 64, 0, 0⟩,  bits := 10 }
  , { net := ⟨224, 0, 0, 0⟩,   bits := 4  }
  , { net := ⟨240, 0, 0, 0⟩,   bits := 4  }
  ]

def Ipv4.isForbiddenEgress (ip : Ipv4) : Bool :=
  forbiddenEgressCidrs.any (ip.inCidr ·)

/-- Valid statically assigned peer IP: in 10.66.0.2..=10.66.0.254 (never network, server, or broadcast). -/
def Ipv4.isValidPeerIp (ip : Ipv4) : Bool :=
  ip.inCidr vpnSubnet && ip.d ≥ 2 && ip.d ≤ 254

theorem quad9_is_public : quad9DotIp.isForbiddenEgress = false := by decide

theorem mss_matches_mtu : tcpMssClamp.toNat + 40 = maxTunnelMtu := by decide

theorem valid_peer_ip_not_server (ip : Ipv4) (h : ip.isValidPeerIp = true) :
    ip ≠ serverVpnIp := by
  intro hEq
  subst hEq
  simp [Ipv4.isValidPeerIp, serverVpnIp] at h

def isSupportedCidrBits (bits : UInt8) : Bool :=
  bits == 4 || bits == 8 || bits == 10 || bits == 12 || bits == 16 || bits == 24 || bits == 32

theorem all_policy_cidrs_supported :
    isSupportedCidrBits vpnSubnet.bits = true ∧
    forbiddenEgressCidrs.all (fun c => isSupportedCidrBits c.bits) = true := by decide

end Spec
