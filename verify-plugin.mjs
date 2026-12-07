#!/usr/bin/env node
/**
 * verify-plugin.mjs — load the plugin and exercise every registered tool.
 *
 * The plugin is loaded by the host at startup, so a tool added here does not
 * appear in a running session until the host is restarted. This script is the
 * check that runs before that restart: it imports the module exactly as the host
 * does and calls each tool's execute() against real files on this device.
 *
 * Usage: node dsh-binary-tools/verify-plugin.mjs
 */

import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";

const here = path.dirname(fileURLToPath(import.meta.url));
const module_ = await import(path.join(here, "index.js"));

const MACHO = "/opt/dsh/DshIOS";
const CAR = "/opt/dsh/Assets.car";
const APP = "/opt/dsh";

const cases = [
  ["macho_inspect", { action: "info", path: MACHO }, /arm64/],
  ["macho_inspect", { action: "exports", path: MACHO }, /mh_execute_header/],
  ["macho_inspect", { action: "swift-types", path: MACHO, filter: "AccountModel", count: 1 }, /AccountModel/],
  ["macho_inspect", { action: "stub", path: MACHO, address: "0x100f0a100" }, /objc_msgSend|stub/],
  ["macho_inspect", { action: "demangle", path: MACHO, symbol: "$s7SwiftUI4ViewP" }, /SwiftUI/],
  ["car_inspect", { action: "header", path: CAR }, /BOMStore|version/],
  ["car_inspect", { action: "list", path: CAR, limit: 3 }, /renditions|B\b/],
  ["car_inspect", { action: "keys", path: CAR }, /asset keys|appearances/],
  ["car_inspect", { action: "metadata", path: CAR }, /carutil|facet/],
  ["bundle_inspect", { action: "info", path: APP }, /identifier:/],
  ["bundle_inspect", { action: "plist", path: path.join(APP, "Info.plist") }, /CFBundle/],
  ["cxx_demangle", { symbol: "__ZTVN6webrtc19FieldTrialParameterIdEE" }, /vtable for/],
];

let passed = 0;
let failed = 0;
const tools = new Map(module_.tools.map((tool) => [tool.name, tool]));

console.log(`registered tools: ${[...tools.keys()].join(", ")}`);
console.log(`macho actions:    ${tools.get("macho_inspect")?.parameters.properties.action.enum.length ?? 0}`);
console.log();

for (const [toolName, args, expectation] of cases) {
  const tool = tools.get(toolName);
  const label = `${toolName} ${args.action ?? "demangle"}`;
  if (tool === undefined) {
    console.log(`FAIL ${label}: not registered`);
    failed += 1;
    continue;
  }
  if (!fs.existsSync(args.path ?? MACHO)) {
    console.log(`SKIP ${label}: ${args.path} missing`);
    continue;
  }
  try {
    const value = await tool.execute(args);
    const text = typeof value === "string" ? value : value?.text ?? JSON.stringify(value);
    if (expectation.test(text)) {
      passed += 1;
      console.log(`ok   ${label}  (${text.split("\n").length} lines)`);
    } else {
      failed += 1;
      console.log(`FAIL ${label}: output did not match ${expectation}`);
      console.log(`     first line: ${text.split("\n")[0]}`);
    }
  } catch (error) {
    failed += 1;
    console.log(`FAIL ${label}: ${error.message}`);
  }
}

console.log();
console.log(`${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
