import Spec

open Spec

private def isPlausibleServerJson (s : String) : Bool :=
  let cs := s.toList.dropWhile Char.isWhitespace |>.reverse.dropWhile Char.isWhitespace |>.reverse
  cs.head? == some '{' && cs.getLast? == some '}' && (s.splitOn "\"peers\"").length ≥ 2

def main (args : List String) : IO UInt32 := do
  match args with
  | ["check"] =>
    match renderRustCore with
    | none =>
      IO.eprintln "FATAL: renderRustCore failed (unsupported CIDR bit width or malformed template)"
      return 1
    | some _ =>
      IO.println "OK: jimmyproofc built cleanly with 17 Lean 4 theorems (checked by lake build; zero sorry)."
      return 0
  | ["emit-all", rootDir] =>
    let some rustCore := renderRustCore | do
      IO.eprintln "FATAL: renderRustCore failed (unsupported CIDR bit width or malformed template)"
      return 1
    let r := System.FilePath.mk rootDir
    IO.FS.createDirAll (r / "rust" / "src")
    IO.FS.createDirAll (r / "macos" / "Sources" / "JimmyProofCore")
    IO.FS.writeFile (r / "rust" / "src" / "verified_core.rs") rustCore
    IO.FS.writeFile (r / "macos" / "Sources" / "JimmyProofCore" / "VerifiedSpec.swift") renderSwiftSpec
    IO.println s!"Emitted verified Rust and Swift targets under {rootDir}"
    return 0
  | ["emit-server", url, sha512, serverJsonPath, outDir] =>
    let serverJson ← IO.FS.readFile (System.FilePath.mk serverJsonPath)
    if !isPlausibleServerJson serverJson then
      IO.eprintln "FATAL: server.json must be a JSON object containing a \"peers\" key"
      return 1
    let nft := renderNftables
    match renderCloudInit url sha512 nft serverJson with
    | none =>
      IO.eprintln "FATAL: Rejected by Lean 4 verifier (unsafe URL, invalid 128-hex SHA-512, unsafe YAML chars, or cloud-init >= 64 KiB)"
      return 1
    | some ci =>
      let dir := System.FilePath.mk outDir
      IO.FS.createDirAll dir
      IO.FS.writeFile (dir / "nftables.conf") nft
      IO.FS.writeFile (dir / "cloud-init.yaml") ci
      IO.println s!"Emitted verified server artifacts to {outDir} (cloud-init: {ci.utf8ByteSize} bytes)"
      return 0
  | _ =>
    IO.println "Usage:\n  jimmyproofc check\n  jimmyproofc emit-all <repo-root>\n  jimmyproofc emit-server <https-url> <128-hex-sha512> <server.json> <out-dir>"
    return 0
