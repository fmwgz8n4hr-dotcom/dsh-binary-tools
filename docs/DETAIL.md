# iOS binary inspection

REA runs on this device but its analysis engines (Ghidra, Hopper, IDA, Kuna, JEB)
and the macOS utilities it wraps (`otool`, `nm`, `class-dump`, `plutil`,
`assetutil`, `c++filt`, `codesign`, `xcrun`) cannot exist on iOS — `rea doctor`
classifies the host as `ios arm64` → `unsupported_host`. This bundle adds five
model tools over a small local toolchain in the workspace, `rea-tools/`, that
covers the static part of that surface with pure JavaScript (including a
WebAssembly ARM64 disassembler) and Python.

| tool | replaces |
|---|---|
| `macho_inspect` | `otool`, `nm`, `class-dump`, `codesign -d`, Hopper/Ghidra listing |
| `package_inspect` | `dpkg-deb -x`, `plutil`, `aapt`, `apksigner`, `baksmali` |
| `car_inspect` | `assetutil --info` |
| `bundle_inspect` | `plutil`, `codesign -d`, `xcrun` |
| `cxx_demangle` | `c++filt`, `llvm-cxxfilt` |

## Tools

### `macho_inspect`

One action per question, all read-only:

| action | returns |
|---|---|
| `info` | architecture, file type, PIE/NX flags, UUID, build/min-OS, dylibs, rpaths, segments and sections |
| `codesign` | signature superblob, CodeDirectory identifier, team ID, hash type, and the entitlements plist |
| `symbols` | defined and undefined symbols with addresses |
| `strings` | `__cstring` literals |
| `objc` | classes, superclasses, ivars, methods with type encodings, categories |
| `bindings` | imported symbols and the address of each bound slot |
| `disasm` | ARM64 instructions for a symbol, address or file offset, with annotations for imports, C strings and Objective-C literals |
| `xrefs` | code sites referencing a symbol, an address or an exact literal |

### `package_inspect`

| action | returns |
|---|---|
| `deb-unpack` | `ar` container members, control keep-fields, and the extracted payload (writes files) |
| `plist` | a tree view of an XML or binary property list, optionally one key |
| `apk-entries` / `apk-manifest` / `apk-classes` | Android zip entries, decoded binary `AndroidManifest.xml` (resource-referenced label/booleans resolved through `resources.arsc`), and DEX class names |
| `apk-verify` | APK Signature Scheme v1/v2/v3: signing block, signer certificates, chunked digest verification and signature verification against the embedded certificate |

## Requirements

The tools call the scripts in `<workspace>/rea-tools`:

- `macho.mjs`, `apk.mjs` — Node 24, plus `capstone-wasm` from that directory's
  `node_modules` (installed once with `pnpm install`; it is a `.wasm` file, not a
  native addon).
- `debunpack.py`, `plistdump.py` — Python 3.15 standard library only.

If the workspace moves, set `REA_TOOLS_DIR` to the new absolute `rea-tools`
directory before the plugin starts.

## Limitations

- Static analysis only: nothing here executes the target.
- `disasm` emits instructions, not decompiled C or pseudocode.
- `xrefs` resolves `ADRP + ADD/LDR` patterns and direct branches; Objective-C
  dispatch happens through `objc_msgSend` with a selector, so method callers are
  found through selector references, not through method addresses.
- Encrypted images (`cryptid=1`, App Store shells) are reported and refused.
- `codesign` parses the embedded signature; it does not evaluate Apple's trust
  chain, so it cannot verify a signature the way `codesign -v` does.
- APK inspection does not decode `resources.arsc`, verify APK signatures, or
  decompile DEX bytecode.

### `car_inspect`

Reads an Apple `Assets.car` (CoreUI BOMStore) with no CoreUI present.

| action | returns |
|---|---|
| `header` | `BOMStore` version, block count, block-table and vars offsets |
| `vars` | the key table (`CARHEADER`, `RENDITIONS`, `FACETKEYS`, `APPEARANCEKEYS`, `KEYFORMAT`, `EXTENDED_METADATA`, `BITMAPKEYS`) |
| `blocks` | the block table, one `(offset, length)` pair per block |
| `tree` | the four trees, their path counts and their `BOMPaths` leaf |
| `list` | every rendition with its name and exact size; `raw` adds the image block id and the 26-byte record, `group` collapses by asset |
| `keys` | the asset names (`FACETKEYS`) and appearances (`APPEARANCEKEYS`) |
| `metadata` | the `carutil` facet summary (`<idiom 1> <scale 3> <gamut 1> …`) |

Sizes are exact — they are the payload block's own length, checked against all
319 renditions on this device. Per-rendition facet values (idiom / scale /
appearance) are not decoded.

### `bundle_inspect`

| action | returns |
|---|---|
| `info` | identifier, version, minimum OS, executable, every Mach-O in the bundle, frameworks, total size, provisioning profile path |
| `plist` | one property list as JSON, XML or binary `bplist00` |
| `provision` | the XML plist inside an `embedded.mobileprovision` |

`info` accepts an `.ipa` too: it unpacks `Payload/*.app/` to a temp directory,
runs the same sweep and deletes the directory afterwards.

### `cxx_demangle`

Itanium C++ ABI demangling: nested names, template argument lists, the
substitution table, builtin type codes, `P`/`R`/`O`/`K`/`V` qualifiers, function
types, constructors, the operator table and `_ZTV`/`_ZTI`/`_ZTS` prefixes. When
the reader cannot continue it returns what it has plus the byte offset rather than
a plausible-looking wrong string.

## Verifying the plugin

The host loads this plugin at startup, so a tool added here does not appear in an
already-running session until the host restarts. Before restarting, check the
module itself:

```
$ node dsh-binary-tools/verify-plugin.mjs
registered tools: macho_inspect, package_inspect, car_inspect, bundle_inspect, cxx_demangle
macho actions:    14

ok   macho_inspect info  (181 lines)
ok   macho_inspect exports  (402 lines)
ok   macho_inspect swift-types  (3 lines)
ok   macho_inspect stub  (10 lines)
ok   macho_inspect demangle  (1 lines)
ok   car_inspect header  (7 lines)
ok   car_inspect list  (4 lines)
ok   car_inspect keys  (81 lines)
ok   car_inspect metadata  (17 lines)
ok   bundle_inspect info  (31 lines)
ok   bundle_inspect plist  (223 lines)
ok   cxx_demangle demangle  (1 lines)

12 passed, 0 failed
```

It imports `index.js` exactly as the host does, then calls each tool's
`execute()` against the real files on this device, so a green run means the
plugin is consistent — not that the running session has picked it up yet.
