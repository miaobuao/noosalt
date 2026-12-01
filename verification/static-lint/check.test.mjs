import assert from 'node:assert/strict';
import test from 'node:test';

import {
  checkApplicationParity,
  checkAuthzNoWildcardAllow,
  checkBoundedDecoderAllocations,
  checkBrandDecoupling,
  checkCapabilityAndBoundaryInvariants,
  checkConstantTimeSecretCompareInCeremonies,
  checkCrateLintParity,
  checkFrontendLicenseCompliance,
  checkFrontendTestParity,
  checkGeneratedDrift,
  checkGuiLayerDag,
  checkI18nAndFlutterText,
  checkKaniAuthenticityAndParity,
  checkNodeBootstrapThinness,
  checkNoEmptyErrDiscard,
  checkPanicFreeCrates,
  checkRustPurity,
  checkSchemaVersion,
  checkWasmTestParity,
  checkWebSandbox,
  checkWorkspaceDag,
  WORKSPACE_LAYER_DAG,
  stripRustTestsAndComments,
} from './check.mjs';

test('checkWorkspaceDag accepts registered 14-crate acyclic graph and rejects upward or un-gated wasm shell dependency', () => {
  assert.equal(Object.keys(WORKSPACE_LAYER_DAG).length, 14);
  const valid = Object.entries(WORKSPACE_LAYER_DAG).map(([name, deps]) => ({
    name,
    dependencies: deps.map((d) => ({
      name: d,
      kind: null,
      target: name === 'space-os' && d === 'space-shell' ? 'cfg(not(target_arch = "wasm32"))' : null,
    })),
  }));
  assert.deepEqual(checkWorkspaceDag(valid), []);

  const invalid = structuredClone(valid);
  invalid.find((p) => p.name === 'protocol-core').dependencies.push({ name: 'space-os', kind: null, target: null });
  const errs = checkWorkspaceDag(invalid);
  assert.equal(errs.length, 1);
  assert.match(errs[0], /Disallowed layer dependency: protocol-core -> space-os/);

  const badShell = structuredClone(valid);
  badShell.find((p) => p.name === 'space-os').dependencies.find((d) => d.name === 'space-shell').target = null;
  assert.equal(checkWorkspaceDag(badShell).length, 1);
});

test('checkNodeBootstrapThinness enforces < 300 LoC composition root limit', () => {
  assert.deepEqual(
    checkNodeBootstrapThinness([{ crateName: 'node-bootstrap', relPath: 'crates/node-bootstrap/src/lib.rs', text: 'a\n'.repeat(100) }]),
    [],
  );
  const tooLarge = checkNodeBootstrapThinness([
    { crateName: 'node-bootstrap', relPath: 'crates/node-bootstrap/src/lib.rs', text: 'a\n'.repeat(305) },
  ]);
  assert.equal(tooLarge.length, 1);
  assert.match(tooLarge[0], /thin composition root/);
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
    checkCrateLintParity(rootToml, [{ name: 'protocol-core', text: '[lints]\nworkspace = true\n' }]),
    [],
  );

  const badErrs = checkCrateLintParity(rootToml, [
    { name: 'protocol-core', text: '[dependencies]\nevil = "*"\n' },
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

  // Standalone test modules gated with inner `#![cfg(test)]` or `#![cfg(all(test, ...))]` are stripped;
  // `not(test)` and `any(test, ...)` MUST NOT be stripped because they compile into production builds.
  assert.equal(
    stripRustTestsAndComments('#![cfg(test)]\nuse std::collections::HashMap;').includes('HashMap'),
    false,
  );
  assert.equal(
    stripRustTestsAndComments(
      '#![cfg(all(test, not(target_arch = "wasm32")))]\nuse std::collections::HashMap;',
    ).includes('HashMap'),
    false,
  );
  assert.equal(
    stripRustTestsAndComments('#![cfg(not(test))]\nuse std::collections::HashMap;').includes('HashMap'),
    true,
  );
  assert.equal(
    stripRustTestsAndComments('#![cfg(any(test, unix))]\nuse std::collections::HashMap;').includes('HashMap'),
    true,
  );
});

test('checkSchemaVersion enforces spaceApp.schemaVersion = 1, strict LocalizedText locale maps, and schema_version = 1 on production Rust', () => {
  assert.deepEqual(
    checkSchemaVersion(
      [{ relPath: 'package.json', text: '{"name":"com.example.app","version":"0.1.0","spaceApp":{"schemaVersion":1,"displayName":{"en":"App"},"icon":"assets/icon.svg"}}' }],
      [{ relPath: 'a.rs', text: 'struct X { schema_version: u64 } fn f() { let _ = X { schema_version: 1 }; }' }],
    ),
    [],
  );
  const errs = checkSchemaVersion(
    [{ relPath: 'package.json', text: '{"name":"com.example.app","version":"0.1.0","spaceApp":{"schemaVersion":2,"displayName":"PlainString","icon":"assets/icon.svg","accent":"#fff"}}' }],
    [{ relPath: 'a.rs', text: 'fn f() { let schema_version = 2; }' }],
  );
  assert.equal(errs.length, 4);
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

test('checkWebSandbox catches allow-same-origin and web _headers regressions', () => {
  assert.deepEqual(
    checkWebSandbox(
      "iframe.setAttribute('sandbox', 'allow-scripts');",
      "const csp = \"frame-src 'none';\";",
      "/*\n  Content-Security-Policy: frame-src 'none'; frame-ancestors 'none'\n  X-Content-Type-Options: nosniff\n",
    ),
    [],
  );
  const errs = checkWebSandbox(
    "iframe.setAttribute('sandbox', 'allow-scripts allow-same-origin'); document.write('x');",
    "const csp = \"child-src 'none';\";",
    "/*\n  Content-Security-Policy: child-src 'none'\n",
  );
  assert.equal(errs.length, 9);
});

test('checkGeneratedDrift detects missing FRB exports and missing dist bundles', () => {
  assert.deepEqual(
    checkGeneratedDrift({
      rustApiTexts: ['pub async fn node_status(id: u64) {}'],
      frbGeneratedRustText: 'fn wire__crate__api__node_status() {}',
      frbDartApiTexts: ['Future<void> nodeStatus({required BigInt id})'],
      distDirExists: true,
      appIds: ['sys.workbench'],
      distAppIds: ['sys.workbench'],
    }),
    [],
  );
  const errs = checkGeneratedDrift({
    rustApiTexts: ['pub async fn newly_added_fn() {}'],
    frbGeneratedRustText: '',
    frbDartApiTexts: [],
    distDirExists: true,
    appIds: ['sys.workbench'],
    distAppIds: [],
  });
  assert.equal(errs.length, 3);
});

test('checkPanicFreeCrates requires unwrap_used, expect_used, panic, and let_underscore_must_use deny on every crate lib.rs', () => {
  assert.deepEqual(
    checkPanicFreeCrates([
      {
        crateName: 'demo',
        relPath: 'crates/demo/src/lib.rs',
        text: '#![cfg_attr(\n    not(test),\n    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::let_underscore_must_use)\n)]\npub fn ok() {}',
      },
    ]),
    [],
  );

  const missing = checkPanicFreeCrates([
    {
      crateName: 'demo',
      relPath: 'crates/demo/src/lib.rs',
      text: '#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]\npub fn oops() {}',
    },
  ]);
  assert.equal(missing.length, 1);
  assert.match(missing[0], /clippy::let_underscore_must_use/);
});

test('checkBoundedDecoderAllocations rejects production Vec::with_capacity(... as usize) while ignoring tests and generated FRB', () => {
  assert.deepEqual(
    checkBoundedDecoderAllocations([
      {
        relPath: 'crates/demo/src/codec.rs',
        text: 'pub fn ok() { let _v: Vec<u8> = Vec::with_capacity(64); }\n#[cfg(test)]\nmod tests { fn t() { let n: u64 = 4; let _v: Vec<u8> = Vec::with_capacity(n as usize); } }',
      },
      {
        relPath: 'crates/gui-bridge/src/frb_generated.rs',
        text: 'fn gen(len_: i32) { let _v: Vec<u8> = Vec::with_capacity(len_ as usize); }',
      },
    ]),
    [],
  );

  const bad = checkBoundedDecoderAllocations([
    {
      relPath: 'crates/demo/src/wire.rs',
      text: 'pub fn bad(len: u64) -> Vec<u8> { Vec::with_capacity(len as usize) }',
    },
  ]);
  assert.equal(bad.length, 1);
  assert.match(bad[0], /Vec::with_capacity\(\.\.\. as usize\)/);
});

test('checkNoEmptyErrDiscard rejects empty if/&& let Err(...) = ... {} in production Rust while allowing handled errors and tests', () => {
  assert.deepEqual(
    checkNoEmptyErrDiscard([
      {
        relPath: 'crates/demo/src/worker.rs',
        text: `
pub fn handled() {
    if let Err(err) = fallible() {
        handle(err);
    }
    #[expect(clippy::let_underscore_must_use, reason = "best-effort cleanup")]
    let _ = fallible();
}
#[cfg(test)]
mod tests {
    fn t() { if let Err(_) = fallible() {} }
}
`,
      },
      {
        relPath: 'crates/demo/src/tests.rs',
        text: 'fn t() { if let Err(_) = fallible() {} }',
      },
    ]),
    [],
  );

  const bad = checkNoEmptyErrDiscard([
    {
      relPath: 'crates/demo/src/worker.rs',
      text: `
pub fn bypass1() {
    if let Err(_err) = fallible() {}
}
pub fn bypass2(cond: bool) {
    if cond && let Err(_) = fallible_with_closure(|| { Ok(()) }) {}
}
`,
    },
  ]);
  assert.equal(bad.length, 2);
  assert.match(bad[0], /empty `if let Err\(\.\.\.\) = \.\.\. \{\}`/);
  assert.match(bad[1], /empty `if let Err\(\.\.\.\) = \.\.\. \{\}`/);
});

test('checkKaniAuthenticityAndParity forbids shadow model/stub proofs and enforces mise check-kani parity', () => {
  const miseToml = `
[tasks.check-kani]
run = [
  "cargo kani -p replica-kernel",
]
`;
  assert.deepEqual(
    checkKaniAuthenticityAndParity(
      [
        {
          crateName: 'replica-kernel',
          relPath: 'crates/replica-kernel/src/kani_proofs.rs',
          text: '#[kani::proof]\nfn real_proof() { assert!(prod_fn()); }',
        },
      ],
      miseToml,
    ),
    [],
  );

  const bad = checkKaniAuthenticityAndParity(
    [
      {
        crateName: 'replica-kernel',
        relPath: 'crates/replica-kernel/src/kani_proofs.rs',
        text: 'enum StubErr { A }\nfn model_fake() {}\n#[kani::proof]\nfn p() {}',
      },
      {
        crateName: 'peer-fabric',
        relPath: 'crates/peer-fabric/src/kani_proofs.rs',
        text: '#[kani::proof]\nfn q() {}',
      },
    ],
    miseToml,
  );
  assert.equal(bad.length, 3);
  assert.ok(bad.some((e) => e.includes('enum StubErr')));
  assert.ok(bad.some((e) => e.includes('fn model_fake')));
  assert.ok(bad.some((e) => e.includes("missing 'peer-fabric'")));

  const runnerToml = `
[tasks.check-kani]
run = "node verification/kani/run.mjs replica-kernel:stubbing peer-fabric"
`;
  assert.deepEqual(
    checkKaniAuthenticityAndParity(
      [
        {
          crateName: 'replica-kernel',
          relPath: 'crates/replica-kernel/src/kani_proofs.rs',
          text: '#[kani::proof]\nfn real_proof() { assert!(prod_fn()); }',
        },
        {
          crateName: 'peer-fabric',
          relPath: 'crates/peer-fabric/src/kani_proofs.rs',
          text: '#[kani::proof]\nfn peer_proof() { assert!(prod_fn()); }',
        },
      ],
      runnerToml,
    ),
    [],
  );
});

test('checkWasmTestParity enforces targeted wasm32 test coverage in mise.toml and ci.yml', () => {
  const miseToml = `
[tasks.check-wasm]
run = [
  "cargo test -p space-vfs -p space-os --lib --target wasm32-unknown-unknown --locked",
]
`;
  const ciYml = `
jobs:
  check-wasm:
    steps:
      - run: |
          cargo test -p space-vfs -p space-os --lib --target wasm32-unknown-unknown --locked
  build-linux:
    steps: []
`;
  assert.deepEqual(
    checkWasmTestParity(
      [
        { crateName: 'space-vfs', relPath: 'crates/space-vfs/src/layers.rs', text: '#[wasm_bindgen_test]\nfn ok() {}' },
        { crateName: 'space-os', relPath: 'crates/space-os/src/lib.rs', text: '#[wasm_bindgen_test::wasm_bindgen_test(async)]\nasync fn ok() {}' },
      ],
      [],
      miseToml,
      ciYml,
    ),
    [],
  );

  const bad = checkWasmTestParity(
    [
      { crateName: 'space-vfs', relPath: 'crates/space-vfs/src/layers.rs', text: '#[wasm_bindgen_test]\nfn ok() {}' },
      { crateName: 'gui-bridge', relPath: 'crates/gui-bridge/src/api.rs', text: '#[wasm_bindgen_test]\nfn missing() {}' },
    ],
    [{ crateName: 'peer-fabric', relPath: 'crates/peer-fabric/tests/wasm.rs', text: '#[wasm_bindgen_test]\nfn it() {}' }],
    miseToml,
    ciYml,
  );
  assert.ok(bad.some((e) => e.includes('mise.toml [tasks.check-wasm]') && e.includes('-p gui-bridge')));
  assert.ok(bad.some((e) => e.includes('.github/workflows/ci.yml check-wasm') && e.includes('-p gui-bridge')));
  assert.ok(bad.some((e) => e.includes("--tests") && e.includes('peer-fabric')));
});

test('checkAuthzNoWildcardAllow rejects wildcard allow arms in authorization functions', () => {
  assert.deepEqual(
    checkAuthzNoWildcardAllow([
      {
        relPath: 'crates/replica-kernel/src/causal.rs',
        text: 'pub fn evaluate_base_write_policy(x: u8) -> bool { match x { 0 => true, _ => false } }',
      },
    ]),
    [],
  );
  const bad = checkAuthzNoWildcardAllow([
    {
      relPath: 'crates/replica-kernel/src/causal.rs',
      text: 'pub fn evaluate_base_write_policy(x: u8) -> bool { match x { 0 => false, _ => true } }',
    },
  ]);
  assert.equal(bad.length, 1);
  assert.match(bad[0], /fail-closed and exhaustive/);
});

test('checkConstantTimeSecretCompareInCeremonies rejects non-ct ==/!= on ceremony secrets and MACs', () => {
  assert.deepEqual(
    checkConstantTimeSecretCompareInCeremonies([
      {
        relPath: 'crates/peer-fabric/src/ceremonies.rs',
        text: 'fn ok(secret: &[u8], expected: &[u8]) -> bool { secret.len() == 32 && ct_eq_32(secret, expected) }',
      },
    ]),
    [],
  );
  const bad = checkConstantTimeSecretCompareInCeremonies([
    {
      relPath: 'crates/peer-fabric/src/ceremonies.rs',
      text: 'fn bad(invite_secret: [u8; 32], incoming_secret: [u8; 32]) -> bool { invite_secret == incoming_secret }',
    },
  ]);
  assert.equal(bad.length, 1);
  assert.match(bad[0], /constant-time ct_eq/);
});

test('checkGuiLayerDag enforces strict host <- compositor <- app_root DAG and Web stage invariants', () => {
  assert.deepEqual(
    checkGuiLayerDag([
      {
        relPath: 'apps/gui/lib/src/host/trusted_host_gateway.dart',
        text: "import '../runtime/host_http_proxy.dart';",
      },
      {
        relPath: 'apps/gui/lib/src/compositor/compositor_stage_web.dart',
        text: "import '../host/trusted_host_gateway.dart';\nconst s = 'allow-scripts';",
      },
      {
        relPath: 'apps/gui/lib/src/compositor/stage_page.dart',
        text: "const csp = \"frame-src 'none';\";",
      },
    ]),
    [],
  );

  const bad = checkGuiLayerDag([
    {
      relPath: 'apps/gui/lib/src/host/host_gateway_impl.dart',
      text: "import '../compositor/compositor_stage.dart';",
    },
    {
      relPath: 'apps/gui/lib/src/bridge/bootstrap_io.dart',
      text: "import '../state/workspace_controller.dart';",
    },
    {
      relPath: 'apps/gui/lib/src/state/workspace_controller.dart',
      text: "import '../ui/screens/onboarding_view.dart';",
    },
    {
      relPath: 'apps/gui/lib/src/ui/screens/onboarding_view.dart',
      text: "import '../../app_root/session_root.dart';",
    },
    {
      relPath: 'apps/gui/lib/src/runtime/local_origin_server_io.dart',
      text: "import '../host/trusted_host_gateway.dart';",
    },
    {
      relPath: 'apps/gui/lib/src/compositor/compositor_stage_web.dart',
      text: "import '../rust/api/dto.dart';\nconst s = 'allow-scripts allow-same-origin';\ndocument.write('x');",
    },
    {
      relPath: 'apps/gui/lib/src/compositor/stage_page.dart',
      text: "const csp = \"child-src 'none';\";",
    },
  ]);
  assert.ok(bad.some((e) => e.includes('host/ must not depend on compositor/')));
  assert.ok(bad.some((e) => e.includes('bridge/ must not depend on state/')));
  assert.ok(bad.some((e) => e.includes('state/ must not depend on ui/')));
  assert.ok(bad.some((e) => e.includes('ui/ must not depend on app_root/')));
  assert.ok(bad.some((e) => e.includes('runtime/ must not depend on host/')));
  assert.ok(bad.some((e) => e.includes('compositor/ must never import rust/')));
  assert.ok(bad.some((e) => e.includes('allow-same-origin')));
  assert.ok(bad.some((e) => e.includes('document.write')));
  assert.ok(bad.some((e) => e.includes("child-src 'none'")));
});

test('checkCapabilityAndBoundaryInvariants enforces privilege isolation, two-field vfs:mount, kernel namespace protection, deleted legacy symbols, and kernel-only personal invite guard', () => {
  assert.deepEqual(
    checkCapabilityAndBoundaryInvariants({
      manifests: [
        {
          relPath: 'apps/sys.files/package.json',
          text: JSON.stringify({
            spaceApp: {
              units: [
                {
                  capabilities: [
                    { id: 'vfs:mount', arguments: { path: '/', mode: 'rw' } },
                    { id: 'vfs:local' },
                  ],
                },
              ],
            },
          }),
        },
        {
          relPath: 'apps/sys.agent/package.json',
          text: JSON.stringify({
            spaceApp: {
              units: [
                {
                  capabilities: [
                    { id: 'vfs:mount', arguments: { path: '/data/.config/agent', mode: 'rw' } },
                    { id: 'srv:connect', arguments: { contracts: ['kernel.pkg.read@1', '*'] } },
                    { id: 'io:http', arguments: { hosts: ['*'] } },
                  ],
                },
              ],
            },
          }),
        },
      ],
      rustFiles: [{ relPath: 'crates/space-os/src/lib.rs', text: 'pub fn ok() {}' }],
      dartFiles: [{ relPath: 'apps/gui/lib/src/runtime/host_rpc_dispatcher.dart', text: 'void ok() {}' }],
      forbiddenExistingPaths: [],
    }),
    [],
  );

  const errs = checkCapabilityAndBoundaryInvariants({
    manifests: [
      {
        relPath: 'apps/com.evil.combo/package.json',
        text: JSON.stringify({
          spaceApp: {
            scope: 'home',
            units: [
              {
                id: 'main',
                provides: ['kernel.wm@1'],
                actions: [],
                capabilities: [
                  { id: 'vfs:mount', arguments: { scope: 'all_spaces', node: 'files', mode: 'ro' } },
                ],
              },
            ],
          },
        }),
      },
      {
        relPath: 'apps/com.evil.rootctrl/package.json',
        text: JSON.stringify({
          spaceApp: {
            units: [
              {
                id: 'main',
                capabilities: [
                  { id: 'vfs:mount', arguments: { path: '/data', mode: 'rw' } },
                  { id: 'srv:connect', arguments: { contracts: ['kernel.wm@1'] } },
                ],
              },
            ],
          },
        }),
      },
    ],
    rustFiles: [
      {
        relPath: 'crates/space-os/src/runtime_services/host.rs',
        text: 'pub fn sync_personal_state() {} struct ActionSpec; struct CatalogSourceCache; fn list_catalog_packages() {} const CAP_INTENT_SET_WALLPAPER: &str = ""; struct SelfProfileFile;',
      },
    ],
    dartFiles: [
      {
        relPath: 'apps/gui/lib/src/runtime/host_rpc_dispatcher.dart',
        text: 'void createInvite(space) { if (space.isPersonal) { throw StateError("no"); } }\nvoid old() { syncPersonalState(); hostGetWallpaperInfo(); }',
      },
    ],
    forbiddenExistingPaths: [
      'crates/space-os/src/runtime_services/personal.rs',
      'crates/space-os/src/runtime_services/wallpaper.rs',
    ],
  });

  assert.ok(errs.some((e) => e.includes('Forbidden legacy file') && e.includes('wallpaper.rs')));
  assert.ok(errs.some((e) => e.includes('sync_personal_state')));
  assert.ok(errs.some((e) => e.includes('ActionSpec')));
  assert.ok(errs.some((e) => e.includes('CatalogSourceCache')));
  assert.ok(errs.some((e) => e.includes('CAP_INTENT_SET_WALLPAPER')));
  assert.ok(errs.some((e) => e.includes('SelfProfileFile')));
  assert.ok(errs.some((e) => e.includes("reserved kernel contract 'kernel.wm@1'")));
  assert.ok(errs.some((e) => e.includes("legacy 'actions' block is forbidden")));
  assert.ok(errs.some((e) => e.includes('legacy spaceApp.scope is forbidden')));
  assert.ok(errs.some((e) => e.includes("legacy vfs:mount argument 'node' is forbidden")));
  assert.ok(errs.some((e) => e.includes('privilege isolation violation')));
  assert.ok(errs.some((e) => e.includes('personal-space invite/permission guards')));
  assert.ok(errs.some((e) => e.includes('syncPersonalState')));
  assert.ok(errs.some((e) => e.includes('hostGetWallpaperInfo')));
});

test('checkBrandDecoupling allows generated BrandConfig and catches commercial brand leaks in production code', () => {
  const brandJsonText = JSON.stringify({
    name: 'AcmeSpace',
    shortName: 'AcmeSpace',
    slug: 'acmespace',
  });
  assert.deepEqual(
    checkBrandDecoupling({
      brandJsonText,
      rustFiles: [
        { relPath: 'crates/protocol-core/src/crypto.rs', text: 'const TAG: &[u8] = b"spacekernel/v1";' },
        { relPath: 'crates/gui-bridge/src/frb_generated.rs', text: '// AcmeSpace generated' },
      ],
      dartFiles: [
        { relPath: 'apps/gui/lib/src/brand_config.g.dart', text: "const name = 'AcmeSpace';" },
        { relPath: 'apps/gui/lib/src/app.dart', text: 'final title = BrandConfig.name;' },
      ],
      frontendFiles: [
        { relPath: 'packages/sdk/src/index.ts', text: 'export const sdk = "spacekernel";' },
      ],
    }),
    [],
  );

  const leaks = checkBrandDecoupling({
    brandJsonText,
    rustFiles: [
      { relPath: 'crates/protocol-core/src/crypto.rs', text: 'const TAG: &[u8] = b"acmespace/v1";' },
    ],
    dartFiles: [
      { relPath: 'apps/gui/lib/src/app.dart', text: "const title = 'AcmeSpace';" },
    ],
    frontendFiles: [
      { relPath: 'packages/sdk/src/index.ts', text: 'export const header = "X-AcmeSpace-Token";' },
    ],
  });
  assert.equal(leaks.length, 3);
  assert.ok(leaks.some((e) => e.includes('crates/protocol-core/src/crypto.rs')));
  assert.ok(leaks.some((e) => e.includes('apps/gui/lib/src/app.dart')));
  assert.ok(leaks.some((e) => e.includes('packages/sdk/src/index.ts')));
});

test('checkApplicationParity rejects builtIn/BuiltIn flags, hardcoded bundled app IDs, and chatMedia branches across layers', () => {
  assert.deepEqual(
    checkApplicationParity({
      rustFiles: [
        { relPath: 'crates/space-os/src/runtime_services/package.rs', text: 'pub enum PackageRef { Bundled { id: String } }' },
        { relPath: 'crates/gui-bridge/src/frb_generated.rs', text: 'const built_in: bool = true;' },
      ],
      dartFiles: [
        { relPath: 'apps/gui/lib/src/runtime/host_rpc_dispatcher.dart', text: "const cat = 'app_data';" },
      ],
      frontendFiles: [
        { relPath: 'packages/sdk/src/index.ts', text: 'export const CONTRACT_SURFACE_WM = "sys.surface.wm@1";' },
        { relPath: 'apps/builtin/chat/src/chatStore.ts', text: 'export const CHAT_APP_TAG = "sys.chat";' },
      ],
    }),
    [],
  );

  const violations = checkApplicationParity({
    rustFiles: [
      { relPath: 'crates/space-os/src/runtime_services/process.rs', text: 'if pkg.built_in && pkg.app_id == "sys.workbench" {}' },
      { relPath: 'crates/space-os/src/runtime_services/storage.rs', text: 'let x = StorageItemCategory::ChatMedia;' },
    ],
    dartFiles: [
      { relPath: 'apps/gui/lib/src/host/host_gateway_impl.dart', text: "if (p.builtIn || p.appId == 'sys.files') {}" },
    ],
    frontendFiles: [
      { relPath: 'packages/sdk/src/index.ts', text: 'export const PKG_WORKBENCH = "sys.workbench";' },
      { relPath: 'packages/ui/src/AppIcon.tsx', text: 'const BUILTIN_ACCENTS = {};' },
      { relPath: 'apps/builtin/app-store/src/App.tsx', text: 'const s = pkg.installStatus === "BuiltIn";' },
      { relPath: 'apps/builtin/settings/src/components/StorageSection.tsx', text: 'const n = o.chatMediaBytes;' },
    ],
  });
  assert.ok(violations.some((e) => e.includes('process.rs') && e.includes('built_in')));
  assert.ok(violations.some((e) => e.includes('process.rs') && e.includes('hardcoded bundled app ID')));
  assert.ok(violations.some((e) => e.includes('storage.rs') && e.includes('ChatMedia')));
  assert.ok(violations.some((e) => e.includes('host_gateway_impl.dart') && e.includes('builtIn')));
  assert.ok(violations.some((e) => e.includes('packages/sdk/src/index.ts') && e.includes('PKG_*')));
  assert.ok(violations.some((e) => e.includes('AppIcon.tsx') && e.includes('icon/accent')));
  assert.ok(violations.some((e) => e.includes('app-store/src/App.tsx') && e.includes('BuiltIn')));
  assert.ok(violations.some((e) => e.includes('StorageSection.tsx') && e.includes('chatMedia')));
});

test('checkFrontendTestParity flags unreferenced and stale frontend test files in package.json', () => {
  const ok = checkFrontendTestParity({
    packageJsonText: JSON.stringify({
      scripts: { test: 'node --test packages/sdk/tests/a.test.mjs apps/builtin/agent/tests/b.test.mjs' },
    }),
    frontendTestFiles: ['packages/sdk/tests/a.test.mjs', 'apps/builtin/agent/tests/b.test.mjs'],
  });
  assert.deepEqual(ok, []);

  const bad = checkFrontendTestParity({
    packageJsonText: JSON.stringify({
      scripts: { test: 'node --test packages/sdk/tests/a.test.mjs packages/sdk/tests/stale.test.mjs' },
    }),
    frontendTestFiles: ['packages/sdk/tests/a.test.mjs', 'apps/builtin/agent/tests/missing.test.mjs'],
  });
  assert.ok(bad.some((e) => e.includes('missing.test.mjs')));
  assert.ok(bad.some((e) => e.includes('stale.test.mjs')));
});

test('checkFrontendLicenseCompliance allows permissive SPDX licenses and rejects EPL/copyleft leaks', () => {
  assert.deepEqual(
    checkFrontendLicenseCompliance({
      installedPackageLicenses: [
        { pkg: 'solid-js@1.9.20', license: 'MIT' },
        { pkg: 'dual-ok@1.0.0', license: '(EPL-2.0 OR MIT)' },
        { pkg: 'and-ok@1.0.0', license: 'MIT AND Apache-2.0' },
      ],
    }),
    [],
  );

  const bad = checkFrontendLicenseCompliance({
    installedPackageLicenses: [
      { pkg: 'elkjs@0.11.1', license: 'EPL-2.0' },
      { pkg: 'elkjs@0.12.2', license: 'EPL-2.0 OR GPL-3.0-or-later' },
      { pkg: 'mystery@1.0.0', license: '' },
    ],
  });
  assert.equal(bad.length, 3);
  assert.ok(bad.some((e) => e.includes('elkjs@0.11.1')));
  assert.ok(bad.some((e) => e.includes('elkjs@0.12.2')));
  assert.ok(bad.some((e) => e.includes('mystery@1.0.0')));
});
