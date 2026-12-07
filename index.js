/**
 * re-tools — Host-only DSH plugin exposing the iOS static-inspection toolchain.
 *
 * REA runs on this device but its native engines (Ghidra/Hopper/IDA/Kuna/JEB)
 * and the macOS utilities it wraps (otool/nm/class-dump/plutil) cannot exist on
 * iOS. The scripts in ../rea-tools close that gap with pure JavaScript and
 * Python. This plugin exposes them as model tools so any session can call them
 * without a shell round-trip.
 *
 * Every tool is read-only except `package_inspect` action `deb-unpack`, which
 * writes the extracted payload to the requested directory.
 *
 * @module @local/binary-tools
 */

import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

export const name = 'binary-tools'
export const inject = ['tools']

const here = dirname(fileURLToPath(import.meta.url))
const TOOLS_DIR = process.env.REA_TOOLS_DIR ?? join(dirname(here), 'rea-tools')
const MAX_LINES = 400

/** Run a tool script and turn its stdout/stderr into a bounded text result. */
function run(executable, script, args) {
  const result = spawnSync(executable, [join(TOOLS_DIR, script), ...args], {
    encoding: 'utf8',
    timeout: 180_000,
    maxBuffer: 16 * 1024 * 1024,
  })
  if (result.error !== undefined && result.error !== null) {
    throw new Error(`${script}: ${result.error.message}`)
  }
  const stdout = (result.stdout ?? '').trimEnd()
  const stderr = (result.stderr ?? '').trimEnd()
  if (result.status !== 0) {
    throw new Error(`${script} exited ${result.status}${stderr ? `: ${stderr}` : ''}${stdout ? `\n${stdout}` : ''}`)
  }
  const lines = stdout.length === 0 ? [] : stdout.split('\n')
  const shown = lines.slice(0, MAX_LINES)
  const suffix = stderr.length === 0 ? '' : `\n[stderr] ${stderr}`
  const truncated = lines.length > shown.length
    ? `\n[truncated: showing ${shown.length} of ${lines.length} lines; narrow the request]`
    : ''
  return { text: `${shown.join('\n')}${truncated}${suffix}` }
}


/**
 * Reject a definition whose JSON Schema would be sent to the model provider and
 * fail every request. The registry validates only `output.schema`; an invalid
 * `parameters` schema (for example a per-property `required: true` left over
 * from DSH's ParameterSchemaSpec form) otherwise poisons every model call in
 * the profile. Failing activation here is recoverable; failing every request is
 * not.
 * @param tool - the definition about to be registered.
 */
function assertProviderSafeSchema(tool) {
  const violations = []
  const walk = (node, path) => {
    if (node === null || typeof node !== 'object') return
    if (Array.isArray(node)) {
      node.forEach((item, index) => walk(item, `${path}[${index}]`))
      return
    }
    for (const [key, value] of Object.entries(node)) {
      const here = `${path}.${key}`
      if (key === 'required') {
        if (!Array.isArray(value)) violations.push(`${here} must be an array of property names`)
        else if (value.some((entry) => typeof entry !== 'string')) violations.push(`${here} must contain strings`)
      }
      walk(value, here)
    }
  }
  walk(tool.parameters, `${tool.name}.parameters`)
  if (violations.length > 0) {
    throw new Error(`refusing to register ${tool.name}: invalid JSON Schema: ${violations.join('; ')}`)
  }
}

const MACHO_ACTIONS = [
  'info', 'codesign', 'symbols', 'strings', 'objc', 'bindings', 'chained',
  'disasm', 'xrefs', 'exports', 'swift-types', 'decompile', 'stub', 'demangle',
]

function machoArgs(args) {
  const argv = [args.action, args.path]
  if (args.action === 'disasm') {
    if (args.symbol !== undefined) argv.push('--symbol', args.symbol)
    else if (args.address !== undefined) argv.push('--addr', String(args.address))
    else if (args.offset !== undefined) argv.push('--offset', String(args.offset))
    else throw new Error('disasm needs symbol, address or offset')
    if (args.count !== undefined) argv.push('--count', String(args.count))
  }
  if (args.action === 'xrefs') {
    if (args.symbol !== undefined) argv.push('--symbol', args.symbol)
    else if (args.address !== undefined) argv.push('--addr', String(args.address))
    else if (args.string !== undefined) argv.push('--string', args.string)
    else throw new Error('xrefs needs symbol, address or string')
  }
  if (args.action === 'decompile') {
    if (args.symbol !== undefined) argv.push('--symbol', args.symbol)
    else if (args.address !== undefined) argv.push('--addr', String(args.address))
    else if (args.offset !== undefined) argv.push('--offset', String(args.offset))
    else throw new Error('decompile needs symbol, address or offset')
    if (args.count !== undefined) argv.push('--count', String(args.count))
    if (args.pseudoOnly === true) argv.push('--pseudo-only')
    if (args.noAnnotate === true) argv.push('--no-annotate')
  }
  if (args.action === 'stub') {
    if (args.address === undefined) throw new Error('stub needs an address')
    argv.push('--addr', String(args.address))
  }
  if (args.action === 'demangle') {
    if (args.symbol === undefined) throw new Error('demangle needs a symbol')
    argv.pop()  // demangle takes no path
    argv.push(args.symbol)
  }
  if (args.action === 'swift-types') {
    if (args.filter !== undefined) argv.push('--filter', args.filter)
    if (args.count !== undefined) argv.push('--count', String(args.count))
    if (args.stats === true) argv.push('--stats')
    if (args.builtinTags === true) argv.push('--builtin-tags')
  }
  return argv
}

const machoInspect = {
  name: 'macho_inspect',
  description:
    'Statically inspect a Mach-O image (iOS/macOS executable, dylib, framework or bundle binary) on this device. '
    + 'Returns structure, imports, symbols, Objective-C classes, code-signature entitlements, ARM64 disassembly or cross-references. '
    + 'This is a static reader: it never runs the target, and it produces instructions rather than decompiled pseudocode. '
    + 'Encryption is reported per file range: only file offsets inside the LC_ENCRYPTION_INFO_64 range are refused, the rest of __text disassembles normally.',
  parameters: {
    type: 'object',
    additionalProperties: false,
    required: ['action', 'path'],
    properties: {
      action: {
        type: 'string',
        enum: MACHO_ACTIONS,
        description:
          'info: header, hardening flags, dylibs, segments/sections. '
          + 'codesign: signature blobs, identifier, team ID, entitlements. '
          + 'symbols: symbol table. strings: __cstring literals. '
          + 'objc: classes, ivars, methods. bindings: imported symbols and their slots. '
          + 'chained: the LC_DYLD_CHAINED_FIXUPS pointer table (per-segment lanes, top imports). '
          + 'disasm: ARM64 instructions (needs symbol, address or offset). '
          + 'xrefs: references to a symbol, address or literal string.',
      },
      path: { type: 'string', description: 'Absolute path to the Mach-O file.' },
      symbol: { type: 'string', description: 'disasm/xrefs: exact symbol name, e.g. "-[LogVC reload]" or _tailOfFile.' },
      address: { type: 'string', description: 'disasm/xrefs: virtual address in hex, e.g. "0x100004480".' },
      offset: { type: 'integer', description: 'disasm: file offset in bytes (decimal or 0x hex).' },
      count: { type: 'integer', description: 'disasm: number of instructions to decode (default: until the next symbol or 64).' },
      string: { type: 'string', description: 'xrefs: exact C string or Objective-C literal to locate.' },
      filter: { type: 'string', description: 'swift-types: only types whose name contains this text.' },
      stats: { type: 'boolean', description: 'swift-types: report field-type coverage instead of listing.' },
      builtinTags: { type: 'boolean', description: 'swift-types: group fields by builtin type tag.' },
      pseudoOnly: { type: 'boolean', description: 'decompile: skip the instruction listing, keep the pseudo-C.' },
      noAnnotate: { type: 'boolean', description: 'decompile/disasm: suppress symbol, string and selector annotations.' },
    },
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      required: ['text'],
      properties: { text: { type: 'string' } },
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
  },
  timeoutMs: 180_000,
  async execute(args) {
    return run('node', 'macho.mjs', machoArgs(args))
  },
}

const packageInspect = {
  name: 'package_inspect',
  description:
    'Statically inspect an app package or metadata file on this device: unpack a Debian package, read a property list, read an Android APK manifest and DEX class names, or verify APK Signature Scheme v2/v3 digests and signatures. '
    + 'deb-unpack writes the extracted payload to the requested output directory; the other actions only read.',
  parameters: {
    type: 'object',
    additionalProperties: false,
    required: ['action', 'path'],
    properties: {
      action: {
        type: 'string',
        enum: ['deb-unpack', 'plist', 'apk-entries', 'apk-manifest', 'apk-classes', 'apk-verify', 'dex-methods', 'dex-smali'],
        description:
          'deb-unpack: extract ar data/control payload to outputDir. '
          + 'plist: print an XML or binary property list (key to select one top-level key). '
          + 'apk-entries: list zip entries. apk-manifest: decoded AndroidManifest (package, SDK levels, permissions, components). '
          + 'apk-classes: class names from all classes*.dex files. '
          + 'apk-verify: APK Signature Scheme v1/v2/v3 report with digest and signature verification against the embedded certificates (no trust-chain evaluation). '
          + 'dex-methods: method signatures, access flags and code size (optionally for one class). '
          + 'dex-smali: dalvik assembly for a class, or a single method with methodName (a disassembler, not a decompiler).',
      },
      path: { type: 'string', description: 'Absolute path to the .deb, .plist or .apk file.' },
      outputDir: { type: 'string', description: 'deb-unpack: absolute directory to extract into.' },
      members: { type: 'string', enum: ['data', 'control', 'all'], description: 'deb-unpack: which payload to extract (default data).' },
      listOnly: { type: 'boolean', description: 'deb-unpack: list container members and control fields without extracting.' },
      key: { type: 'string', description: 'plist: print only this top-level key.' },
      limit: { type: 'integer', description: 'apk-classes: maximum classes to print (default 300).' },
      className: { type: 'string', description: 'dex-methods/dex-smali: dotted Java class name, e.g. com.example.Main.' },
      methodName: { type: 'string', description: 'dex-smali: emit only this method (name without descriptor).' },
    },
  },
  output: {
    schema: {
      type: 'object',
      additionalProperties: false,
      required: ['text'],
      properties: { text: { type: 'string' } },
    },
    render: (_args, value) => [{ type: 'text', text: value.text }],
  },
  timeoutMs: 180_000,
  async execute(args) {
    if (args.action === 'deb-unpack') {
      if (args.outputDir === undefined && args.listOnly !== true) throw new Error('deb-unpack needs outputDir unless listOnly is true')
      const argv = [args.path]
      if (args.outputDir !== undefined) argv.push('--out', args.outputDir)
      if (args.members !== undefined) argv.push('--members', args.members)
      if (args.listOnly === true) argv.push('--list')
      return run('python3', 'debunpack.py', argv)
    }
    if (args.action === 'plist') {
      const argv = [args.path]
      if (args.key !== undefined) argv.push('--key', args.key)
      return run('python3', 'plistdump.py', argv)
    }
    if (args.action === 'apk-entries') return run('node', 'apk.mjs', ['entries', args.path])
    if (args.action === 'apk-manifest') return run('node', 'apk.mjs', ['manifest', args.path])
    if (args.action === 'apk-classes') {
      const argv = ['classes', args.path]
      if (args.limit !== undefined) argv.push('--limit', String(args.limit))
      return run('node', 'apk.mjs', argv)
    }
    if (args.action === 'apk-verify') return run('node', 'apk-verify.mjs', [args.path, '--json'])
    if (args.action === 'dex-methods') {
      const argv = ['methods', args.path]
      if (args.className !== undefined) argv.push('--class', args.className)
      return run('node', 'dex.mjs', argv)
    }
    if (args.action === 'dex-smali') {
      if (args.className === undefined) throw new Error('dex-smali needs className')
      const argv = ['smali', args.path, '--class', args.className]
      if (args.methodName !== undefined) argv.push('--method', args.methodName)
      return run('node', 'dex.mjs', argv)
    }
    throw new Error(`unknown action: ${String(args.action)}`)
  },
}

/**
 * Register the inspection tools. Both shells out to the scripts in
 * `../rea-tools`; nothing is registered when the directory is missing.
 * @param ctx - plugin context.
 */
export function apply(ctx) {
  for (const tool of tools) {
    assertProviderSafeSchema(tool)
    ctx.tools.register(tool)
  }
}

/** The registered definitions, exported so the JSON Schema can be validated offline. */

const carInspect = {
  name: 'car_inspect',
  description:
    'Read an Apple Assets.car (CoreUI BOMStore) archive on this device: the container header, the vars key table, '
    + 'the block table, the four trees with their BOMPaths leaves, every rendition with its name and size, the asset '
    + 'keystore and the build-tool facet summary. assetutil does not exist on iOS, so this is read in plain JavaScript. '
    + 'Per-rendition facet values (idiom/scale/appearance) are not decoded; sizes are exact (the payload block length).',
  parameters: {
    type: 'object',
    additionalProperties: false,
    required: ['action', 'path'],
    properties: {
      action: {
        type: 'string',
        enum: ['header', 'vars', 'blocks', 'tree', 'list', 'keys', 'metadata'],
        description:
          'header: container summary. vars: the key table. blocks: the block table (limit applies). '
          + 'tree: the four trees and their leaves. list: every rendition with name and size. '
          + 'keys: asset names and appearances. metadata: the carutil facet summary.',
      },
      path: { type: 'string', description: 'Absolute path to the Assets.car file.' },
      limit: { type: 'integer', description: 'list/blocks: how many rows to print.' },
      raw: { type: 'boolean', description: 'list: also print the image block id and the 26-byte rendition record.' },
      group: { type: 'boolean', description: 'list: group renditions by asset instead of listing flat.' },
    },
  },
  output: {
    schema: { type: 'object', additionalProperties: false, required: ['text'], properties: { text: { type: 'string' } } },
    render: (_args, value) => [{ type: 'text', text: value.text }],
  },
  timeoutMs: 120_000,
  async execute(args) {
    const argv = [args.action, args.path]
    if (args.limit !== undefined) argv.push('--limit', String(args.limit))
    if (args.raw === true) argv.push('--raw')
    if (args.group === true) argv.push('--group')
    return run('node', 'car.mjs', argv)
  },
}

const bundleInspect = {
  name: 'bundle_inspect',
  description:
    'Inspect an iOS app bundle or .ipa on this device: identifier, version, minimum OS, the executable, every Mach-O it '
    + 'contains, frameworks, total size, and the provisioning profile plist. plutil and xcrun do not exist on iOS, so the '
    + 'Info.plist is decoded directly, including the binary bplist00 form a real device ships.',
  parameters: {
    type: 'object',
    additionalProperties: false,
    required: ['action', 'path'],
    properties: {
      action: {
        type: 'string',
        enum: ['info', 'plist', 'provision'],
        description:
          'info: bundle summary from a .app directory or a .ipa (unpacked to a temp dir). '
          + 'plist: decode one property list to JSON. '
          + 'provision: the XML plist embedded in an embedded.mobileprovision.',
      },
      path: { type: 'string', description: 'Absolute path to the .app directory, .ipa, .plist or .mobileprovision.' },
    },
  },
  output: {
    schema: { type: 'object', additionalProperties: false, required: ['text'], properties: { text: { type: 'string' } } },
    render: (_args, value) => [{ type: 'text', text: value.text }],
  },
  timeoutMs: 120_000,
  async execute(args) {
    return run('node', 'bundle.mjs', [args.action, args.path])
  },
}

const cxxDemangle = {
  name: 'cxx_demangle',
  description:
    'Demangle Itanium C++ symbols (c++filt does not exist on iOS). Handles nested names, template argument lists, the '
    + 'substitution table, builtin type codes, pointer/reference qualifiers, function types, constructors, the operator '
    + 'table and the _ZTV/_ZTI/_ZTS prefixes. When the reader cannot continue it returns what it has plus the byte offset '
    + 'rather than a plausible-looking wrong string.',
  parameters: {
    type: 'object',
    additionalProperties: false,
    required: ['symbol'],
    properties: {
      symbol: { type: 'string', description: 'The mangled symbol, with or without a leading underscore.' },
    },
  },
  output: {
    schema: { type: 'object', additionalProperties: false, required: ['text'], properties: { text: { type: 'string' } } },
    render: (_args, value) => [{ type: 'text', text: value.text }],
  },
  timeoutMs: 30_000,
  async execute(args) {
    return run('node', 'cxx.mjs', ['demangle', args.symbol])
  },
}

export const tools = [machoInspect, packageInspect, carInspect, bundleInspect, cxxDemangle]
