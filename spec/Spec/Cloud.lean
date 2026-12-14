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
  "import ipaddress, json, subprocess, sys\n" ++
  "rs = json.loads(subprocess.check_output([\"nft\", \"-j\", \"list\", \"ruleset\"]))[\"nftables\"]\n" ++
  "t_objs = [x[\"table\"] for x in rs if \"table\" in x]\n" ++
  "if any(t.get(\"flags\") for t in t_objs): sys.exit(1)\n" ++
  "tbls = {(t[\"family\"], t[\"name\"]) for t in t_objs}\n" ++
  "if len(t_objs) != 2 or tbls != {(\"inet\", \"jimmyproof\"), (\"ip\", \"jimmyproof_nat\")}: sys.exit(1)\n" ++
  "ch = {}; rl = {}\n" ++
  "for x in rs:\n" ++
  "    if \"chain\" in x: c = x[\"chain\"]; ch.setdefault((c[\"family\"], c[\"table\"]), {})[c[\"name\"]] = c\n" ++
  "    elif \"rule\" in x: r = x[\"rule\"]; rl.setdefault((r[\"family\"], r[\"table\"], r[\"chain\"]), []).append(r.get(\"expr\", []))\n" ++
  "ich = ch.get((\"inet\", \"jimmyproof\"), {})\n" ++
  "if set(ich) != {\"input\", \"forward\", \"output\"}: sys.exit(1)\n" ++
  "for n, p in ((\"input\", \"drop\"), (\"forward\", \"drop\"), (\"output\", \"accept\")):\n" ++
  "    c = ich[n]\n" ++
  "    if c.get(\"type\") != \"filter\" or c.get(\"hook\") != n or c.get(\"policy\") != p or c.get(\"prio\") != 0: sys.exit(1)\n" ++
  "def norm(ex, ipv4=False, l4=None):\n" ++
  "    out = []\n" ++
  "    for e in ex:\n" ++
  "        if len(e) != 1: sys.exit(1)\n" ++
  "        k = next(iter(e))\n" ++
  "        if k not in (\"match\", \"drop\", \"accept\", \"mangle\", \"masquerade\"): sys.exit(1)\n" ++
  "        if ipv4 and e == {\"match\": {\"op\": \"==\", \"left\": {\"meta\": {\"key\": \"nfproto\"}}, \"right\": \"ipv4\"}}: continue\n" ++
  "        if l4 and e == {\"match\": {\"op\": \"==\", \"left\": {\"meta\": {\"key\": \"l4proto\"}}, \"right\": l4}}: continue\n" ++
  "        out.append(e)\n" ++
  "    return out\n" ++
  "def m(op, l, r): return {\"match\": {\"op\": op, \"left\": l, \"right\": r}}\n" ++
  "IIF = {\"meta\": {\"key\": \"iifname\"}}; OIF = {\"meta\": {\"key\": \"oifname\"}}\n" ++
  "CTS = {\"ct\": {\"key\": \"state\"}}; IPD = {\"payload\": {\"protocol\": \"ip\", \"field\": \"daddr\"}}; IPS = {\"payload\": {\"protocol\": \"ip\", \"field\": \"saddr\"}}\n" ++
  "VPN = {\"prefix\": {\"addr\": \"10.66.0.0\", \"len\": 24}}; IMDS = {\"prefix\": {\"addr\": \"169.254.0.0\", \"len\": 16}}\n" ++
  "def is_ct(e, want):\n" ++
  "    if \"match\" not in e: return False\n" ++
  "    mm = e[\"match\"]; r = mm.get(\"right\")\n" ++
  "    got = {r} if isinstance(r, str) else (set(r) if isinstance(r, list) else set())\n" ++
  "    return mm.get(\"op\") in (\"in\", \"==\") and mm.get(\"left\") == CTS and got == want\n" ++
  "inp_raw = rl.get((\"inet\", \"jimmyproof\", \"input\"), [])\n" ++
  "if len(inp_raw) != 5: sys.exit(1)\n" ++
  "inp = [norm(inp_raw[0]), norm(inp_raw[1]), norm(inp_raw[2]), norm(inp_raw[3], l4=\"udp\"), norm(inp_raw[4])]\n" ++
  "if inp[0] != [m(\"==\", IIF, \"lo\"), {\"accept\": None}] or len(inp[1]) != 2 or not is_ct(inp[1][0], {\"invalid\"}) or inp[1][1] != {\"drop\": None} or len(inp[2]) != 2 or not is_ct(inp[2][0], {\"established\", \"related\"}) or inp[2][1] != {\"accept\": None} or inp[3] != [m(\"==\", IIF, \"eth0\"), m(\"==\", {\"payload\": {\"protocol\": \"udp\", \"field\": \"dport\"}}, 443), {\"accept\": None}] or inp[4] != [{\"drop\": None}]: sys.exit(1)\n" ++
  "fwd_raw = rl.get((\"inet\", \"jimmyproof\", \"forward\"), [])\n" ++
  "if len(fwd_raw) != 7: sys.exit(1)\n" ++
  "fwd = [norm(fwd_raw[0]), norm(fwd_raw[1], ipv4=True), norm(fwd_raw[2]), norm(fwd_raw[3], l4=\"tcp\"), norm(fwd_raw[4], ipv4=True), norm(fwd_raw[5], ipv4=True), norm(fwd_raw[6])]\n" ++
  "def exact_forb(ex):\n" ++
  "    if len(ex) != 3 or ex[0] != m(\"==\", IIF, \"tun0\") or ex[2] != {\"drop\": None} or \"match\" not in ex[1]: return False\n" ++
  "    r = ex[1][\"match\"]\n" ++
  "    if r.get(\"op\") != \"==\" or r.get(\"left\") != IPD or not isinstance(r.get(\"right\"), dict) or \"set\" not in r[\"right\"]: return False\n" ++
  "    nets = []\n" ++
  "    for item in r[\"right\"][\"set\"]:\n" ++
  "        if isinstance(item, dict) and set(item) == {\"prefix\"}: nets.append(ipaddress.ip_network(f\"{item['prefix']['addr']}/{item['prefix']['len']}\", strict=True))\n" ++
  "        elif isinstance(item, dict) and set(item) == {\"range\"} and isinstance(item[\"range\"], list) and len(item[\"range\"]) == 2: nets.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(item[\"range\"][0]), ipaddress.IPv4Address(item[\"range\"][1])))\n" ++
  "        else: return False\n" ++
  "    req = [ipaddress.ip_network(q) for q in (\"169.254.0.0/16\",\"127.0.0.0/8\",\"0.0.0.0/8\",\"10.0.0.0/8\",\"172.16.0.0/12\",\"192.168.0.0/16\",\"100.64.0.0/10\",\"224.0.0.0/4\",\"240.0.0.0/4\")]\n" ++
  "    return list(ipaddress.collapse_addresses(nets)) == list(ipaddress.collapse_addresses(req))\n" ++
  "def is_mss_clamp(ex):\n" ++
  "    if len(ex) != 3 or \"match\" not in ex[0] or \"match\" not in ex[1] or \"mangle\" not in ex[2]: return False\n" ++
  "    f0 = ex[0][\"match\"]; f1 = ex[1][\"match\"]; mg = ex[2][\"mangle\"]\n" ++
  "    if f0.get(\"op\") != \"==\" or f0.get(\"right\") != \"syn\" or not isinstance(f0.get(\"left\"), dict) or \"&\" not in f0[\"left\"]: return False\n" ++
  "    ba = f0[\"left\"][\"&\"]; mask = ba[1] if isinstance(ba, list) and len(ba) == 2 and ba[0] == {\"payload\": {\"protocol\": \"tcp\", \"field\": \"flags\"}} else None\n" ++
  "    mask_ok = (isinstance(mask, list) and set(mask) == {\"syn\", \"rst\"}) or (isinstance(mask, dict) and \"|\" in mask and isinstance(mask[\"|\"], list) and set(mask[\"|\"]) == {\"syn\", \"rst\"})\n" ++
  "    mss = {\"tcp option\": {\"name\": \"maxseg\", \"field\": \"size\"}}\n" ++
  "    return mask_ok and f1 == {\"op\": \">\", \"left\": mss, \"right\": 1112} and mg == {\"key\": mss, \"value\": 1112}\n" ++
  "if len(fwd[0]) != 2 or not is_ct(fwd[0][0], {\"invalid\"}) or fwd[0][1] != {\"drop\": None} or not exact_forb(fwd[1]) or fwd[2] != [m(\"==\", IIF, \"tun0\"), m(\"==\", OIF, \"tun0\"), {\"drop\": None}] or not is_mss_clamp(fwd[3]) or len(fwd[4]) != 5 or fwd[4][0] != m(\"==\", IIF, \"eth0\") or fwd[4][1] != m(\"==\", OIF, \"tun0\") or not is_ct(fwd[4][2], {\"established\", \"related\"}) or fwd[4][3] != m(\"==\", IPD, VPN) or fwd[4][4] != {\"accept\": None} or fwd[5] != [m(\"==\", IIF, \"tun0\"), m(\"==\", OIF, \"eth0\"), m(\"==\", IPS, VPN), {\"accept\": None}] or fwd[6] != [{\"drop\": None}]: sys.exit(1)\n" ++
  "out_raw = rl.get((\"inet\", \"jimmyproof\", \"output\"), [])\n" ++
  "if [norm(x, ipv4=True) for x in out_raw] != [[m(\"==\", IPD, IMDS), {\"drop\": None}]]: sys.exit(1)\n" ++
  "nch = ch.get((\"ip\", \"jimmyproof_nat\"), {}); pc = nch.get(\"postrouting\")\n" ++
  "if set(nch) != {\"postrouting\"} or not pc or pc.get(\"type\") != \"nat\" or pc.get(\"hook\") != \"postrouting\" or pc.get(\"policy\") != \"accept\" or pc.get(\"prio\") != 100 or [norm(x) for x in rl.get((\"ip\", \"jimmyproof_nat\", \"postrouting\"), [])] != [[m(\"==\", IPS, VPN), m(\"==\", OIF, \"eth0\"), {\"masquerade\": None}]]: sys.exit(1)"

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
      ExecStartPost=+/bin/rm -f /etc/jimmyproof/server.json
      Restart=no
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
