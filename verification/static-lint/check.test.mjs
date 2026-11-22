import assert from 'node:assert/strict';
import test from 'node:test';

import {
  checkCrateLintParity,
  checkGeneratedDrift,
  checkI18nAndFlutterText,
  checkRustPurity,
  checkSchemaVersion,
  checkWebSandbox,
  checkWorkspaceDag,
  WORKSPACE_LAYER_DAG,
  stripRustTestsAndComments,
} from './check.mjs';

test('checkWorkspaceDag accepts registered acyclic graph and rejects upward dependency', () => {
  const valid = Object.entries(WORKSPACE_LAYER_DAG).map(([name, deps]) => ({
    name,
    dependencies: deps.map((d) => ({ name: d, kind: null })),
  }));
  assert.deepEqual(checkWorkspaceDag(valid), []);

  const invalid = structuredClone(valid);
  invalid.find((p) => p.name === 'protocol-types').dependencies.push({ name: 'space-apps', kind: null });
  const errs = checkWorkspaceDag(invalid);
  assert.equal(errs.length, 1);
  assert.match(errs[0], /Disallowed layer dependency: protocol-types -> space-apps/);
});

test('checkCrateLintParity catches missing workspace lint inheritance and wildcard versions', () => {
  const rootToml = `
[workspace.lints.clippy]
await_holding_lock = "deny"
cast_sign_loss = "deny"
dbg_macro = "deny"
exit = "deny"
fn_to_numeric_cast_any = "deny"
large_futures = "deny"
lossy_float_literal = "deny"
mem_forget = "deny"
multiple_unsafe_ops_per_block = "deny"
print_stderr = "deny"
print_stdout = "deny"
rest_pat_in_fully_bound_structs = "deny"
todo = "deny"
undocumented_unsafe_blocks = "deny"
unimplemented = "deny"
`;
  assert.deepEqual(
    checkCrateLintParity(rootToml, [{ name: 'protocol-types', text: '[lints]\nworkspace = true\n' }]),
    [],
  );

  const badErrs = checkCrateLintParity(rootToml, [
    { name: 'protocol-types', text: '[dependencies]\nevil = "*"\n' },
  ]);
  assert.ok(badErrs.some((e) => e.includes('wildcard dependency')));
  assert.ok(badErrs.some((e) => e.includes('[lints] workspace = true')));
});

test('stripRustTestsAndComments and checkRustPurity ignore #[cfg(test)] and catch production violations', () => {
  const cleanTestOnly = `
pub fn ok() {}
#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    fn helper() { let _ = std::time::Instant::now(); std::fs::read("x"); }
}
`;
  assert.equal(
    stripRustTestsAndComments(cleanTestOnly).includes('HashMap'),
    false,
  );
  assert.deepEqual(
    checkRustPurity([{ crateName: 'replica-kernel', relPath: 'crates/replica-kernel/src/foo.rs', text: cleanTestOnly }]),
    [],
  );

  const badProd = checkRustPurity([
    {
      crateName: 'replica-kernel',
      relPath: 'crates/replica-kernel/src/foo.rs',
      text: 'use std::collections::HashMap; pub fn x() { let _ = std::time::SystemTime::now(); }',
    },
  ]);
  assert.equal(badProd.length, 2);
});

test('checkSchemaVersion enforces schema_version = 1 on manifests and production Rust', () => {
  assert.deepEqual(
    checkSchemaVersion(
      [{ relPath: 'manifest.json', text: '{"schema_version": 1}' }],
      [{ relPath: 'a.rs', text: 'struct X { schema_version: u64 } fn f() { let _ = X { schema_version: 1 }; }' }],
    ),
    [],
  );
  const errs = checkSchemaVersion(
    [{ relPath: 'manifest.json', text: '{"schema_version": 2}' }],
    [{ relPath: 'a.rs', text: 'fn f() { let schema_version = 2; }' }],
  );
  assert.equal(errs.length, 2);
});

test('checkI18nAndFlutterText enforces ARB placeholder symmetry, TS locale keys, and no hardcoded Dart Text', () => {
  const pass = checkI18nAndFlutterText({
    enArbText: '{"greeting": "Hi {name}"}',
    zhArbText: '{"greeting": "你好 {name}"}',
    appLocales: [
      {
        appId: 'demo',
        enText: 'export const en = { title: "Demo", count: (n: number) => `${n}` };',
        zhText: 'export const zh = { title: "示例", count: (n: number) => `${n}` };',
      },
    ],
    dartFiles: [{ relPath: 'a.dart', text: "Text(l10n.greeting('x'))\nText('\${l10n.greeting} ($accountLabel)')" }],
  });
  assert.deepEqual(pass, []);

  const fail = checkI18nAndFlutterText({
    enArbText: '{"greeting": "Hi {name}", "onlyEn": "x"}',
    zhArbText: '{"greeting": "你好 {wrong}"}',
    appLocales: [
      {
        appId: 'demo',
        enText: 'export const en = { title: "Demo", missingInZh: "a" };',
        zhText: 'export const zh = { title: "示例" };',
      },
    ],
    dartFiles: [{ relPath: 'a.dart', text: "Text('Hardcoded button label')" }],
  });
  assert.equal(fail.length, 4);
});

test('checkWebSandbox catches allow-same-origin regressions', () => {
  assert.deepEqual(
    checkWebSandbox(
      "iframe.setAttribute('sandbox', 'allow-scripts');",
      'iframe.setAttribute("sandbox", "allow-scripts"); iframe.srcdoc = html;',
    ),
    [],
  );
  const errs = checkWebSandbox(
    "iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin');",
    'iframe.setAttribute("sandbox", "allow-scripts allow-same-origin"); iframe.srcdoc = html;',
  );
  assert.equal(errs.length, 3);
});

test('checkGeneratedDrift detects missing FRB exports and missing dist bundles', () => {
  assert.deepEqual(
    checkGeneratedDrift({
      rustApiTexts: ['pub async fn node_status(id: u64) {}'],
      frbGeneratedRustText: 'fn wire__crate__api__node_status() {}',
      frbDartApiTexts: ['Future<void> nodeStatus({required BigInt id})'],
      distDirExists: true,
      appIds: ['com.noosalt.desktop'],
      distAppIds: ['com.noosalt.desktop'],
    }),
    [],
  );
  const errs = checkGeneratedDrift({
    rustApiTexts: ['pub async fn newly_added_fn() {}'],
    frbGeneratedRustText: '',
    frbDartApiTexts: [],
    distDirExists: true,
    appIds: ['com.noosalt.desktop'],
    distAppIds: [],
  });
  assert.equal(errs.length, 3);
});
