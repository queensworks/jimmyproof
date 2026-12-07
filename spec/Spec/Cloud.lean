import Spec.Net
import Spec.Firewall

namespace Spec

/-! ## Single-Source Sealed `CloudInit` AST -/

inductive BootPhase | bootcmd | writeFiles | sshdStart | runcmd deriving DecidableEq, Repr
def BootPhase.ord : BootPhase → Nat | .bootcmd => 0 | .writeFiles => 1 | .sshdStart => 2 | .runcmd => 3

inductive BootAction
  | maskSshAndTtyNow
  | installAndLoadNftables (nftConf : String)
  | installVerifyAndStartVpn (url : String) (sha512Hex : String)
  deriving DecidableEq, Repr

structure BootStep where
  phase  : BootPhase
  action : BootAction
  deriving DecidableEq, Repr

def isHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')

def isValidSha512Hex (s : String) : Bool :=
  s.length == 128 && s.toList.all isHexChar

def isSafeUrlChar (c : Char) : Bool :=
  ('a' ≤ c && c ≤ 'z') || ('A' ≤ c && c ≤ 'Z') || ('0' ≤ c && c ≤ '9') ||
  c == ':' || c == '/' || c == '.' || c == '-' || c == '_' || c == '~'

def isSafeHttpsUrl (s : String) : Bool :=
  s.startsWith "https://" && s.length > 8 && s.toList.all isSafeUrlChar

/-- Reject C0/C1 control chars (except LF/TAB) and non-LF YAML line breaks (`\r`, NEL, LS, PS). -/
def isSafeBlockText (s : String) : Bool :=
  s.toList.all fun c =>
    let n := c.toNat
    (n == 0x09 || n == 0x0A || n ≥ 0x20) &&
    !(0x7F ≤ n && n ≤ 0x9F) && n != 0x2028 && n != 0x2029

theorem safe_url_forbids_quote_and_newline (s : String) (h : isSafeHttpsUrl s = true) :
    '\'' ∉ s.toList ∧ '\n' ∉ s.toList ∧ '$' ∉ s.toList := by
  unfold isSafeHttpsUrl at h
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  refine ⟨?_, ?_, ?_⟩
  · intro hIn; have := h.2 '\'' hIn; simp [isSafeUrlChar] at this
  · intro hIn; have := h.2 '\n' hIn; simp [isSafeUrlChar] at this
  · intro hIn; have := h.2 '$' hIn; simp [isSafeUrlChar] at this

def sealedBootPlan (nftConf url sha512 : String) : List BootStep :=
  [ { phase := .bootcmd, action := .maskSshAndTtyNow }
  , { phase := .bootcmd, action := .installAndLoadNftables nftConf }
  , { phase := .runcmd,  action := .installVerifyAndStartVpn url sha512 }
  ]

private def indentBlock (spaces : Nat) (text : String) : String :=
  let pad := String.ofList (List.replicate spaces ' ')
  String.intercalate "\n" ((text.splitOn "\n").map (pad ++ ·))

private def nftPolicyCheckCmd : String := "/usr/local/sbin/jp-check-nft"

def renderBootActionYaml : BootAction → String
  | .maskSshAndTtyNow =>
    "  - - /bin/sh\n    - -eu\n    - -c\n    - |\n      systemctl mask --now ssh ssh.socket sshd getty@tty1.service serial-getty@ttyS0.service 2>/dev/null || true\n      rm -rf /root/.ssh /home/*/.ssh /etc/ssh/ssh_host_*\n      passwd -l root || true\n      usermod -s /usr/sbin/nologin root || true"
  | .installAndLoadNftables nftConf =>
    let nftInd := indentBlock 6 nftConf
    s!"  - - /bin/sh\n    - -eu\n    - -c\n    - |\n      command -v nft >/dev/null 2>&1 || (for i in 1 2 3; do apt-get update -qq && apt-get install -y -qq nftables && break; sleep 3; done)\n      cat <<'NFTEOF' > /etc/nftables.conf\n{nftInd}\n      NFTEOF\n      chmod 0600 /etc/nftables.conf\n      nft -f /etc/nftables.conf\n      nft list chain inet jimmyproof input | grep -q 'policy drop'\n      nft list chain inet jimmyproof forward | grep -q 'policy drop'\n      systemctl enable --now nftables\n      cat <<'SYSEOF' > /etc/sysctl.d/99-jimmyproof.conf\n      net.ipv4.ip_forward = 1\n      net.ipv6.conf.all.disable_ipv6 = 1\n      net.ipv6.conf.default.disable_ipv6 = 1\n      net.ipv4.conf.all.rp_filter = 1\n      net.ipv4.icmp_echo_ignore_all = 1\n      SYSEOF\n      sysctl --system"
  | .installVerifyAndStartVpn url sha512 =>
    s!"  - - /bin/sh\n    - -eu\n    - -c\n    - |\n      umask 077\n      {nftPolicyCheckCmd}\n      tmp=$(mktemp /usr/local/bin/.jimmyproof-server.XXXXXX)\n      trap 'rm -f \"$tmp\"' EXIT\n      curl -fsSL --retry 5 --retry-all-errors --proto '=https' --tlsv1.3 -o \"$tmp\" '{url}'\n      printf '%s  %s\\n' '{sha512}' \"$tmp\" | sha512sum -c -\n      chmod 0555 \"$tmp\"\n      chown root:root \"$tmp\"\n      mv -f \"$tmp\" /usr/local/bin/jimmyproof-server\n      printf '%s  %s\\n' '{sha512}' '/usr/local/bin/jimmyproof-server' > /etc/jimmyproof/server.sha512\n      chmod 0400 /etc/jimmyproof/server.sha512\n      systemctl daemon-reload\n      systemctl enable --now jimmyproof-server.service\n      rm -f /var/lib/cloud/instance/user-data* /var/lib/cloud/instance/cloud-config.txt /var/lib/cloud/instance/obj.pkl /var/lib/cloud/instances/*/user-data* /var/lib/cloud/instances/*/cloud-config.txt /var/lib/cloud/instances/*/obj.pkl 2>/dev/null || true"

private def jpCheckNftScript : String :=
  "#!/usr/bin/env python3\n" ++
  "import json, subprocess, sys\n" ++
  "r = json.loads(subprocess.check_output([\"nft\", \"-j\", \"list\", \"table\", \"inet\", \"jimmyproof\"]))[\"nftables\"]\n" ++
  "ch = {x[\"chain\"][\"name\"]: x[\"chain\"] for x in r if \"chain\" in x}\n" ++
  "for name, pol in ((\"input\", \"drop\"), (\"forward\", \"drop\"), (\"output\", \"accept\")):\n" ++
  "    c = ch.get(name)\n" ++
  "    if not c or c.get(\"type\") != \"filter\" or c.get(\"hook\") != name or c.get(\"policy\") != pol:\n" ++
  "        sys.exit(1)\n" ++
  "rules = {}\n" ++
  "for x in r:\n" ++
  "    if \"rule\" in x:\n" ++
  "        rules.setdefault(x[\"rule\"][\"chain\"], []).append(x[\"rule\"].get(\"expr\", []))\n" ++
  "def is_verdict(ex, v): return any(v in e for e in ex)\n" ++
  "def matches(ex): return [e[\"match\"] for e in ex if \"match\" in e]\n" ++
  "for ex in rules.get(\"input\", []):\n" ++
  "    if is_verdict(ex, \"jump\") or is_verdict(ex, \"goto\"): sys.exit(1)\n" ++
  "    if is_verdict(ex, \"accept\"):\n" ++
  "        ms = matches(ex)\n" ++
  "        ok_lo = len(ms) == 1 and ms[0] == {\"op\": \"==\", \"left\": {\"meta\": {\"key\": \"iifname\"}}, \"right\": \"lo\"}\n" ++
  "        ok_est = len(ms) == 1 and ms[0].get(\"op\") == \"in\" and ms[0].get(\"left\") == {\"ct\": {\"key\": \"state\"}} and set(ms[0].get(\"right\", [])) <= {\"established\", \"related\"}\n" ++
  "        ok_vpn = len(ms) == 2 and {\"op\": \"==\", \"left\": {\"meta\": {\"key\": \"iifname\"}}, \"right\": \"eth0\"} in ms and {\"op\": \"==\", \"left\": {\"payload\": {\"protocol\": \"udp\", \"field\": \"dport\"}}, \"right\": 443} in ms\n" ++
  "        if not (ok_lo or ok_est or ok_vpn): sys.exit(1)\n" ++
  "for ex in rules.get(\"forward\", []):\n" ++
  "    if is_verdict(ex, \"jump\") or is_verdict(ex, \"goto\"): sys.exit(1)\n" ++
  "    if is_verdict(ex, \"accept\"):\n" ++
  "        ms = matches(ex)\n" ++
  "        has_vpn = any(m.get(\"op\") == \"==\" and m.get(\"right\") == {\"prefix\": {\"addr\": \"10.66.0.0\", \"len\": 24}} for m in ms)\n" ++
  "        has_if = any(m.get(\"left\") == {\"meta\": {\"key\": \"iifname\"}} and m.get(\"right\") in (\"eth0\", \"tun0\") for m in ms)\n" ++
  "        if not (has_vpn and has_if): sys.exit(1)\n" ++
  "out_r = rules.get(\"output\", [])\n" ++
  "imds_m = {\"op\": \"==\", \"left\": {\"payload\": {\"protocol\": \"ip\", \"field\": \"daddr\"}}, \"right\": {\"prefix\": {\"addr\": \"169.254.0.0\", \"len\": 16}}}\n" ++
  "if not out_r or not is_verdict(out_r[0], \"drop\") or matches(out_r[0]) != [imds_m]:\n" ++
  "    sys.exit(1)"

def renderCloudInitBody (url sha512 nftConf serverJson : String) : String :=
  let plan := sealedBootPlan nftConf url sha512
  let bootItems := plan.filter (·.phase == .bootcmd) |>.map (fun s => renderBootActionYaml s.action)
  let runItems  := plan.filter (·.phase == .runcmd)  |>.map (fun s => renderBootActionYaml s.action)
  let cfgInd := indentBlock 6 serverJson
  let chkInd := indentBlock 6 jpCheckNftScript
  s!"#cloud-config
package_update: false
package_upgrade: false
ssh_pwauth: false
ssh_deletekeys: false
disable_root: true
write_files:
  - path: /etc/jimmyproof/server.json
    permissions: '0400'
    content: |2
{cfgInd}
  - path: /usr/local/sbin/jp-check-nft
    permissions: '0500'
    content: |
{chkInd}
  - path: /etc/systemd/system/jimmyproof-server.service
    permissions: '0644'
    content: |
      [Unit]
      Description=JimmyProof Sealed PQ VPN
      After=network-online.target nftables.service
      [Service]
      DynamicUser=yes
      LoadCredential=server.json:/etc/jimmyproof/server.json
      ExecStartPre=+{nftPolicyCheckCmd}
      ExecStartPre=+/usr/bin/sha512sum -c /etc/jimmyproof/server.sha512
      ExecStart=/usr/local/bin/jimmyproof-server %d/server.json
      Restart=always
      NoNewPrivileges=yes
      ProtectSystem=strict
      ProtectHome=yes
      ProtectKernelTunables=yes
      ProtectKernelModules=yes
      PrivateTmp=yes
      LockPersonality=yes
      RestrictNamespaces=yes
      RestrictAddressFamilies=AF_INET AF_NETLINK
      SystemCallFilter=@system-service
      MemoryDenyWriteExecute=yes
      CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
      AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
      [Install]
      WantedBy=multi-user.target
bootcmd:
{String.intercalate "\n" bootItems}
runcmd:
{String.intercalate "\n" runItems}
"

def renderCloudInit (url sha512 nftConf serverJson : String) : Option String :=
  if !isSafeHttpsUrl url || !isValidSha512Hex sha512 || !isSafeBlockText nftConf || !isSafeBlockText serverJson then none
  else
    let yaml := renderCloudInitBody url sha512 nftConf serverJson
    if yaml.utf8ByteSize < 65536 then some yaml else none

/-- Ordering property in the abstract boot-plan model: SSH masking and nftables installation are scheduled in `bootcmd`, before `writeFiles` and `sshdStart`. -/
theorem bootcmd_precedes_write_files_and_sshd (nft url sha : String) :
    ∀ s ∈ sealedBootPlan nft url sha,
      (s.action = .maskSshAndTtyNow ∨ s.action = .installAndLoadNftables nft) →
        s.phase.ord < BootPhase.writeFiles.ord ∧ s.phase.ord < BootPhase.sshdStart.ord := by
  intro s hs hAct
  simp [sealedBootPlan] at hs
  rcases hs with rfl | rfl | rfl <;> simp_all [BootPhase.ord]

theorem supply_chain_and_size_verified (url sha nft cfg yaml : String)
    (h : renderCloudInit url sha nft cfg = some yaml) :
    isSafeHttpsUrl url = true ∧ isValidSha512Hex sha = true ∧
    isSafeBlockText nft = true ∧ isSafeBlockText cfg = true ∧ yaml.utf8ByteSize < 65536 := by
  unfold renderCloudInit at h
  by_cases hV : (!isSafeHttpsUrl url || !isValidSha512Hex sha || !isSafeBlockText nft || !isSafeBlockText cfg) = true
  · simp [hV] at h
  · by_cases hS : (renderCloudInitBody url sha nft cfg).utf8ByteSize < 65536
    · simp [hV, hS] at h; subst h
      simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at hV
      exact ⟨hV.1.1.1, hV.1.1.2, hV.1.2, hV.2, hS⟩
    · simp [hV, hS] at h

end Spec
