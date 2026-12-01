import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));

/**
 * Explicit workspace crate dependency allowlist enforcing the strict adjacent
 * 6-layer vertical backbone + peripheral drivers (15 crates total).
 * Every workspace crate must appear here, and normal/build dependencies may only
 * point strictly downward to explicitly approved crates.
 */
export const WORKSPACE_LAYER_DAG = {
  // Pure deterministic CBOR, domain-separated crypto, isolated zstd blob compression,
  // pure VFS path/trait kernel, and embedded web asset container
  'protocol-core': [],
  'space-vfs': [],
  'sys-apps': [],
  // Pure synchronous replica/causal state-machine kernel
  'replica-kernel': ['protocol-core'],
  // Single-node durable substrate & HAL ports
  'node-substrate': ['replica-kernel'],
  // Peripheral Drivers (depend strictly on node_substrate::hal::*)
  'driver-iroh': ['node-substrate'],
  'driver-storage': ['node-substrate'],
  'driver-keyhost': ['node-substrate'],
  // Event-driven fabric (Gossip Pub/Sub + PeerLink Sync/Fetch + Blind Drop)
  'peer-fabric': ['node-substrate'],
  // Sandboxed POSIX Shell (native + standalone wasm32 worker entry)
  'space-shell': ['space-vfs'],
  'space-shell-wasm': ['space-shell', 'space-vfs'],
  // Space OS (projectors -> vfs -> runtime_services; space-shell strictly native-only)
  'space-os': ['peer-fabric', 'space-shell', 'space-vfs'],
  // Thin Composition Root (< 300 LoC, zero business logic)
  'node-bootstrap': [
    'driver-iroh',
    'driver-keyhost',
    'driver-storage',
    'node-substrate',
    'peer-fabric',
    'space-os',
    'sys-apps',
  ],
  // Thin Flutter Rust Bridge
  'gui-bridge': ['node-bootstrap', 'space-os'],
};

const PURE_DETERMINISTIC_CRATES = [
  'protocol-core',
  'replica-kernel',
  'space-vfs',
];

const MIRRORED_LINTS_ALLOWLIST = new Set(['driver-keyhost', 'gui-bridge']);

function walkFiles(dir, predicate, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, predicate, out);
    } else if (entry.isFile() && predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Strip `//` and block comments as well as `#[cfg(test)]` /
 * `#[cfg(any(..., test, ...))]` / `#[cfg(all(..., test, ...))]` items from Rust source,
 * preserving line structure where practical.
 */
export function stripRustTestsAndComments(source) {
  const n = source.length;
  // First build a comment/string mask so brace & attribute scanning never trips on string literals or comments.
  const chars = [...source];
  const noComments = [];
  let i = 0;
  while (i < n) {
    const ch = chars[i];
    const next = chars[i + 1];
    if (ch === '/' && next === '/') {
      while (i < n && chars[i] !== '\n') {
        noComments.push(' ');
        i += 1;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
      noComments.push(' ', ' ');
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (chars[i] === '/' && chars[i + 1] === '*') {
          depth += 1;
          noComments.push(' ', ' ');
          i += 2;
        } else if (chars[i] === '*' && chars[i + 1] === '/') {
          depth -= 1;
          noComments.push(' ', ' ');
          i += 2;
        } else {
          noComments.push(chars[i] === '\n' ? '\n' : ' ');
          i += 1;
        }
      }
      continue;
    }
    noComments.push(ch);
    i += 1;
  }

  const text = noComments.join('');
  if (hasStrictTestOnlyInnerCfgAttr(text)) {
    return text.replace(/[^\n]/g, ' ');
  }
  // Scan for #[cfg(...)] attributes that gate on `test` and skip the attributed item.
  const out = [];
  let idx = 0;
  while (idx < text.length) {
    if (text[idx] === '#' && text.slice(idx).match(/^#\s*\[\s*cfg\s*\(/)) {
      const attrEnd = findBalancedParen(text, idx);
      if (attrEnd !== -1) {
        const attrBody = text.slice(idx, attrEnd + 1);
        if (isTestCfgAttr(attrBody)) {
          const itemEnd = skipRustAttributedItem(text, attrEnd + 1);
          for (let k = idx; k < itemEnd; k += 1) {
            out.push(text[k] === '\n' ? '\n' : ' ');
          }
          idx = itemEnd;
          continue;
        }
      }
    }
    out.push(text[idx]);
    idx += 1;
  }
  return out.join('');
}

function isTestCfgAttr(attrText) {
  return /\btest\b/.test(attrText);
}

function splitTopLevelCommas(expr) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < expr.length; i += 1) {
    const ch = expr[i];
    if (ch === '(') depth += 1;
    else if (ch === ')') depth -= 1;
    else if (ch === ',' && depth === 0) {
      parts.push(expr.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(expr.slice(start).trim());
  return parts;
}

function isStrictTestOnlyCfgExpr(expr) {
  const trimmed = expr.trim();
  if (trimmed === 'test') return true;
  const allMatch = /^all\s*\(([\s\S]*)\)$/.exec(trimmed);
  if (!allMatch) return false;
  return splitTopLevelCommas(allMatch[1]).some((arg) => isStrictTestOnlyCfgExpr(arg));
}

function hasStrictTestOnlyInnerCfgAttr(text) {
  let i = 0;
  const n = text.length;
  while (i < n) {
    while (i < n && /\s/.test(text[i])) i += 1;
    if (text[i] !== '#' || text[i + 1] !== '!') break;
    const end = findBalancedParen(text, i);
    if (end === -1) break;
    const attrBody = text.slice(i, end + 1);
    const cfgMatch = /^#!\s*\[\s*cfg\s*\(([\s\S]*)\)\s*\]$/.exec(attrBody);
    if (cfgMatch && isStrictTestOnlyCfgExpr(cfgMatch[1])) {
      return true;
    }
    i = end + 1;
  }
  return false;
}

function findBalancedParen(text, startIdx) {
  let depth = 0;
  let inAttr = false;
  for (let i = startIdx; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '[') {
      depth += 1;
      inAttr = true;
    } else if (ch === ']') {
      depth -= 1;
      if (inAttr && depth === 0) return i;
    } else if (ch === '"') {
      i = skipQuoted(text, i, '"');
    }
  }
  return -1;
}

function skipQuoted(text, startIdx, quote) {
  let i = startIdx + 1;
  while (i < text.length) {
    if (text[i] === '\\') {
      i += 2;
      continue;
    }
    if (text[i] === quote) return i;
    i += 1;
  }
  return text.length - 1;
}

function skipRawString(text, startIdx) {
  // Assumes text[startIdx] is 'r' or 'b' followed by r#*
  let i = startIdx;
  if (text[i] === 'b') i += 1;
  if (text[i] !== 'r') return startIdx;
  i += 1;
  let hashes = 0;
  while (text[i] === '#') {
    hashes += 1;
    i += 1;
  }
  if (text[i] !== '"') return startIdx;
  i += 1;
  while (i < text.length) {
    if (text[i] === '"') {
      let ok = true;
      for (let h = 0; h < hashes; h += 1) {
        if (text[i + 1 + h] !== '#') {
          ok = false;
          break;
        }
      }
      if (ok) return i + hashes;
    }
    i += 1;
  }
  return text.length - 1;
}

function skipRustAttributedItem(text, startIdx) {
  let i = startIdx;
  const n = text.length;
  // Skip subsequent attributes like #[allow(...)] and whitespace
  while (i < n) {
    while (i < n && /\s/.test(text[i])) i += 1;
    if (text[i] === '#' && text[i + 1] !== '!') {
      const end = findBalancedParen(text, i);
      if (end === -1) break;
      i = end + 1;
      continue;
    }
    break;
  }
  let braceDepth = 0;
  let seenBrace = false;
  while (i < n) {
    const ch = text[i];
    if (ch === '"' || (ch === 'b' && text[i + 1] === '"')) {
      i = skipQuoted(text, ch === 'b' ? i + 1 : i, '"') + 1;
      continue;
    }
    if ((ch === 'r' || (ch === 'b' && text[i + 1] === 'r')) && /^b?r#*"/.test(text.slice(i, i + 16))) {
      i = skipRawString(text, i) + 1;
      continue;
    }
    if (ch === '{') {
      braceDepth += 1;
      seenBrace = true;
    } else if (ch === '}') {
      braceDepth -= 1;
      if (seenBrace && braceDepth === 0) {
        return i + 1;
      }
    } else if (ch === ';' && !seenBrace) {
      return i + 1;
    }
    i += 1;
  }
  return n;
}

export function checkWorkspaceDag(packages) {
  const errors = [];
  const wsNames = new Set(packages.map((p) => p.name));
  for (const pkg of packages) {
    const allowed = WORKSPACE_LAYER_DAG[pkg.name];
    if (!allowed) {
      errors.push(`Unregistered workspace crate in LAYER_DAG: ${pkg.name}`);
      continue;
    }
    const allowedSet = new Set(allowed);
    for (const dep of pkg.dependencies) {
      if (!wsNames.has(dep.name)) continue;
      if (dep.kind === 'dev') continue;
      if (!allowedSet.has(dep.name)) {
        errors.push(`Disallowed layer dependency: ${pkg.name} -> ${dep.name}`);
      }
      if (pkg.name === 'space-os' && dep.name === 'space-shell') {
        const target = String(dep.target ?? '');
        if (!target.includes('not(target_arch = "wasm32")')) {
          errors.push(`space-os -> space-shell must be strictly native-only (cfg(not(target_arch = "wasm32"))), got target=${JSON.stringify(dep.target ?? null)}`);
        }
      }
    }
  }
  for (const expected of Object.keys(WORKSPACE_LAYER_DAG)) {
    if (!wsNames.has(expected)) {
      errors.push(`LAYER_DAG references missing workspace crate: ${expected}`);
    }
  }
  return errors;
}

function parseTomlSection(text, sectionHeader) {
  const escaped = sectionHeader.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`^\\[${escaped}\\]\\s*$`, 'm');
  const m = re.exec(text);
  if (!m) return '';
  const rest = text.slice(m.index + m[0].length);
  const nextSec = /^\[/m.exec(rest);
  return nextSec ? rest.slice(0, nextSec.index) : rest;
}

export function checkCrateLintParity(rootTomlText, memberManifests) {
  const errors = [];
  const wsClippy = parseTomlSection(rootTomlText, 'workspace.lints.clippy');
  const requiredClippyRules = [...wsClippy.matchAll(/^([a-z0-9_]+)\s*=\s*"deny"/gm)].map((m) => m[1]);
  if (requiredClippyRules.length < 10) {
    errors.push(`Expected >= 10 denied clippy rules in Cargo.toml, found ${requiredClippyRules.length}`);
  }

  for (const { name, text } of [{ name: '<workspace-root>', text: rootTomlText }, ...memberManifests]) {
    // Reject non-path wildcard dependencies in any dependency table.
    let currentSection = '';
    for (const line of text.split('\n')) {
      const trimmed = line.trim();
      const secMatch = trimmed.match(/^\[(.+)\]$/);
      if (secMatch) {
        currentSection = secMatch[1];
        continue;
      }
      if (!currentSection.endsWith('dependencies')) continue;
      if (trimmed.startsWith('#')) continue;
      if (/^[^#\s=]+\s*=\s*"\*"/.test(trimmed) || (/version\s*=\s*"\*"/.test(trimmed) && !/path\s*=/.test(trimmed))) {
        errors.push(`${name}: wildcard dependency is forbidden (${trimmed})`);
      }
    }

    if (name === '<workspace-root>') continue;
    const lintsSec = parseTomlSection(text, 'lints');
    if (/\bworkspace\s*=\s*true\b/.test(lintsSec)) continue;
    if (!MIRRORED_LINTS_ALLOWLIST.has(name)) {
      errors.push(`${name}: Cargo.toml must set [lints] workspace = true`);
      continue;
    }
    const rustSec = parseTomlSection(text, 'lints.rust');
    const clippySec = parseTomlSection(text, 'lints.clippy');
    if (!/unused_must_use\s*=\s*"(forbid|deny)"/.test(rustSec)) {
      errors.push(`${name}: mirrored [lints.rust] must forbid or deny unused_must_use`);
    }
    if (!/check-cfg\s*=\s*\[.*cfg\(kani\)/.test(rustSec)) {
      errors.push(`${name}: mirrored [lints.rust] unexpected_cfgs must declare cfg(kani)`);
    }
    for (const rule of requiredClippyRules) {
      if (!new RegExp(`^${rule}\\s*=\\s*"deny"`, 'm').test(clippySec)) {
        errors.push(`${name}: mirrored [lints.clippy] missing ${rule} = "deny"`);
      }
    }
  }
  return errors;
}

const REQUIRED_PANIC_FREE_LINTS = [
  'clippy::unwrap_used',
  'clippy::expect_used',
  'clippy::panic',
  'clippy::let_underscore_must_use',
];

export function checkPanicFreeCrates(crateLibs) {
  const errors = [];
  for (const { crateName, relPath, text } of crateLibs) {
    const clean = stripRustTestsAndComments(text);
    const denied = new Set();
    const attrRe = /#!\s*\[\s*(?:cfg_attr\s*\(\s*not\s*\(\s*test\s*\)\s*,\s*)?deny\s*\(([^)]*)\)\s*\)?\s*\]/g;
    for (const m of clean.matchAll(attrRe)) {
      for (const item of m[1].split(',')) {
        const trimmed = item.trim();
        if (trimmed) denied.add(trimmed);
      }
    }
    const missing = REQUIRED_PANIC_FREE_LINTS.filter((lint) => !denied.has(lint));
    if (missing.length > 0) {
      errors.push(
        `${relPath} (${crateName}): missing #![cfg_attr(not(test), deny(${missing.join(', ')}))]`,
      );
    }
  }
  return errors;
}

export function checkBoundedDecoderAllocations(rustFiles) {
  const errors = [];
  const re = /\bVec\s*::\s*with_capacity\s*\([^;{}]*\bas\s+usize\b/g;
  for (const { relPath, text } of rustFiles) {
    if (relPath === 'crates/gui-bridge/src/frb_generated.rs') continue;
    const clean = stripRustTestsAndComments(text);
    for (const m of clean.matchAll(re)) {
      const line = clean.slice(0, m.index).split('\n').length;
      errors.push(
        `${relPath}:${line}: unbounded \`Vec::with_capacity(... as usize)\` is forbidden in production Rust; use Decoder::decode_vec / Decoder::bounded_vec or usize::try_from`,
      );
    }
  }
  return errors;
}

const TEST_ONLY_SRC_FILE_RE = /(?:^|\/)(?:tests\.rs|tests\/.*|[^/]+_tests\.rs)$/;

export function checkNoEmptyErrDiscard(rustFiles) {
  const errors = [];
  const patRe = /(?:\bif|&&)\s+let\s+Err\s*\(/g;
  for (const { relPath, text } of rustFiles) {
    if (relPath === 'crates/gui-bridge/src/frb_generated.rs') continue;
    if (TEST_ONLY_SRC_FILE_RE.test(relPath)) continue;
    const clean = stripRustTestsAndComments(text);
    const n = clean.length;
    for (const m of clean.matchAll(patRe)) {
      // Advance past the `Err(...)` pattern and `=`, then scan balanced tokens to the `if` body `{`.
      let i = m.index + m[0].length - 1; // points at '(' of `Err(`
      let pDepth = 0;
      let bDepth = 0;
      let cDepth = 0;
      let seenEq = false;
      while (i < n) {
        const ch = clean[i];
        if (ch === '"' || (ch === 'b' && clean[i + 1] === '"')) {
          i = skipQuoted(clean, ch === 'b' ? i + 1 : i, '"') + 1;
          continue;
        }
        if ((ch === 'r' || (ch === 'b' && clean[i + 1] === 'r')) && /^b?r#*"/.test(clean.slice(i, i + 16))) {
          i = skipRawString(clean, i) + 1;
          continue;
        }
        if (ch === '(') pDepth += 1;
        else if (ch === ')') pDepth -= 1;
        else if (ch === '[') bDepth += 1;
        else if (ch === ']') bDepth -= 1;
        else if (ch === '=' && pDepth === 0 && bDepth === 0 && cDepth === 0 && !seenEq) {
          seenEq = true;
        } else if (ch === ';' && pDepth === 0 && bDepth === 0 && cDepth === 0) {
          break;
        } else if (ch === '{') {
          if (seenEq && pDepth === 0 && bDepth === 0 && cDepth === 0) {
            let k = i + 1;
            while (k < n && /\s/.test(clean[k])) k += 1;
            if (k < n && clean[k] === '}') {
              const line = clean.slice(0, m.index).split('\n').length;
              errors.push(
                `${relPath}:${line}: empty \`if let Err(...) = ... {}\` error-discard bypass is forbidden in production Rust; propagate/handle the error or document a best-effort discard with #[expect(clippy::let_underscore_must_use, reason = "...")]`,
              );
            }
            break;
          }
          cDepth += 1;
        } else if (ch === '}') {
          if (cDepth === 0) break;
          cDepth -= 1;
        }
        i += 1;
      }
    }
  }
  return errors;
}

export const NODE_BOOTSTRAP_MAX_LOC = 300;

export function checkNodeBootstrapThinness(rustFiles) {
  const errors = [];
  let totalLines = 0;
  for (const { crateName, relPath, text } of rustFiles) {
    if (crateName !== 'node-bootstrap') continue;
    if (TEST_ONLY_SRC_FILE_RE.test(relPath)) continue;
    const lines = text.split('\n').length;
    totalLines += lines;
  }
  if (totalLines >= NODE_BOOTSTRAP_MAX_LOC) {
    errors.push(
      `crates/node-bootstrap must remain a thin composition root (< ${NODE_BOOTSTRAP_MAX_LOC} LoC), found ${totalLines} lines`,
    );
  }
  return errors;
}

export function checkRustPurity(rustFiles) {
  const errors = [];
  for (const { crateName, relPath, text } of rustFiles) {
    if (!PURE_DETERMINISTIC_CRATES.includes(crateName)) continue;
    const clean = stripRustTestsAndComments(text);

    if (/\bstd::fs\b/.test(clean)) {
      errors.push(`${relPath}: non-test std::fs usage is forbidden in ${crateName}`);
    }
    if (/\b(?:std::collections::)?Hash(?:Map|Set)\b/.test(clean)) {
      errors.push(`${relPath}: non-deterministic HashMap/HashSet is forbidden in ${crateName} (use BTreeMap/BTreeSet)`);
    }
    if (/\b(?:std::time::)?SystemTime::now\b/.test(clean) || /\b(?:std::time::)?Instant::now\b/.test(clean)) {
      errors.push(`${relPath}: wall/monotonic clock read (SystemTime::now / Instant::now) is forbidden in ${crateName}`);
    }
  }

  // Strict architectural isolation guards across the entire 15-crate workspace
  const driverCrates = new Set(['driver-iroh', 'driver-storage', 'driver-keyhost']);
  for (const { crateName, relPath, text } of rustFiles) {
    if (relPath === 'crates/gui-bridge/src/frb_generated.rs') continue;
    const clean = stripRustTestsAndComments(text);

    // 1. zstd / zstd_sys strictly isolated to protocol-core/src/blob_compression.rs
    if (relPath !== 'crates/protocol-core/src/blob_compression.rs' && /\bzstd(?:_sys)?\b/.test(clean)) {
      errors.push(`${relPath}: zstd usage is strictly isolated to crates/protocol-core/src/blob_compression.rs`);
    }
    // 2. Pure synchronous core: forbid async/Future in protocol-core and replica-kernel
    if ((crateName === 'protocol-core' || crateName === 'replica-kernel') && /\basync\s+fn\b/.test(clean)) {
      errors.push(`${relPath}: async fn is forbidden in pure synchronous crate ${crateName}`);
    }
    // 3. Substrate/fabric zero vendor leakage (iroh / rusqlite / web_sys) & substrate zero distributed protocol concepts
    if ((crateName === 'node-substrate' || crateName === 'peer-fabric')
      && /\b(?:iroh|rusqlite|web_sys)\b/.test(clean)) {
      errors.push(`${relPath}: vendor driver dependency (iroh/rusqlite/web_sys) is forbidden in ${crateName}`);
    }
    if (crateName === 'node-substrate'
      && /\b(?:SyncObligation|StateDigest|DropBucket|CustodyManifest|PeerCaps)\b/.test(clean)) {
      errors.push(`${relPath}: distributed protocol concept is forbidden in domain-agnostic node-substrate`);
    }
    // 3b. Peripheral driver purity: driver-* may ONLY import node_substrate::hal::*
    if (driverCrates.has(crateName)) {
      if (/\bnode_substrate::(?!hal\b)/.test(clean)) {
        errors.push(`${relPath}: peripheral driver ${crateName} may ONLY import node_substrate::hal::*`);
      }
      if (/\b(?:LocalNode|AccessDomainId|UserIdentity|DeviceIdentity|SignedRecordV1|DomainControlRecordV1|PeerCaps)\b/.test(clean)) {
        errors.push(`${relPath}: peripheral driver ${crateName} must remain domain/identity-agnostic`);
      }
    }
    // 4. space-os strict internal unidirectional isolation: projectors -> vfs -> runtime_services
    if (
      (relPath === 'crates/space-os/src/projectors.rs' || relPath.startsWith('crates/space-os/src/projectors/'))
      && /\bcrate::(?:vfs|runtime_services)\b/.test(clean)
    ) {
      errors.push(`${relPath}: space-os::projectors must not depend on vfs or runtime_services`);
    }
    if (
      (relPath === 'crates/space-os/src/vfs.rs' || relPath.startsWith('crates/space-os/src/vfs/'))
      && /\bcrate::runtime_services\b/.test(clean)
    ) {
      errors.push(`${relPath}: space-os::vfs must not depend on runtime_services`);
    }
    // 5. Entire workspace zero single-app privileged concepts
    if (/\b(?:CrdtDoc|loro)\b|sys\.(?:conversations|member-channel|realtime)/.test(clean)) {
      errors.push(`${relPath}: single-app privileged concept (CrdtDoc/loro/conversations/member-channel/realtime) is forbidden in Rust workspace`);
    }
  }
  return errors;
}

function validateLocalizedTextObj(value, fieldLabel, relPath, errors, requireEnZh = false) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    errors.push(`${relPath}: ${fieldLabel} must be a non-empty BCP-47 locale map object (plain strings are forbidden)`);
    return;
  }
  const keys = Object.keys(value);
  if (keys.length === 0) {
    errors.push(`${relPath}: ${fieldLabel} must not be empty`);
    return;
  }
  const bcp47Re = /^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{1,8}){0,3}$/;
  const seenLower = new Set();
  for (const k of keys) {
    if (!bcp47Re.test(k) || k.length > 35) {
      errors.push(`${relPath}: ${fieldLabel} has invalid BCP-47 locale key '${k}'`);
    }
    const lower = k.toLowerCase();
    if (seenLower.has(lower)) {
      errors.push(`${relPath}: ${fieldLabel} has duplicate locale key '${k}'`);
    }
    seenLower.add(lower);
    const v = value[k];
    if (typeof v !== 'string' || !v.trim()) {
      errors.push(`${relPath}: ${fieldLabel}.${k} must be a non-empty string`);
    }
  }
  if (requireEnZh) {
    if (!seenLower.has('en') || !seenLower.has('zh')) {
      errors.push(`${relPath}: shipped manifest ${fieldLabel} must provide both 'en' and 'zh' entries`);
    }
  }
}

const LEGACY_FLAT_CAP_ARG_KEYS = [
  'scope',
  'scopes',
  'partition',
  'node',
  'mode',
  'subpath',
  'mountPoint',
  'hosts',
  'contracts',
  'actions',
  'slots',
];

const THREE_PLANE_CAP_IDS = new Set([
  'vfs:mount',
  'vfs:local',
  'srv:connect',
  'io:http',
  'io:media',
  'io:shell',
]);

const TIER01_KERNEL_CONTRACTS = new Set([
  'kernel.media@1',
  'kernel.portal.open@1',
  'kernel.portal.pick@1',
  'kernel.portal.save_as@1',
  'kernel.portal.host_asset@1',
  'kernel.domains.children.read@1',
  'kernel.domains.children.manage@1',
  'kernel.domains.read@1',
  'kernel.pubsub.watch@1',
  'kernel.pubsub.ephemeral@1',
  'kernel.pkg.read@1',
]);

function getCapabilityArgs(cap) {
  return cap && typeof cap === 'object' && cap.arguments && typeof cap.arguments === 'object'
    ? cap.arguments
    : {};
}

function isTier2ManifestCapability(cap) {
  if (!cap || typeof cap !== 'object' || typeof cap.id !== 'string') return false;
  const args = getCapabilityArgs(cap);
  switch (cap.id) {
    case 'vfs:mount': {
      const path = typeof args.path === 'string' ? args.path : '/';
      const mode = args.mode ?? 'ro';
      if (path === '/.meta/members' && mode === 'ro') {
        return false;
      }
      return true;
    }
    case 'vfs:local':
    case 'io:http':
    case 'io:media':
    case 'io:shell':
      return true;
    case 'srv:connect': {
      const contracts = Array.isArray(args.contracts) ? args.contracts : [];
      return contracts.some((c) => typeof c === 'string' && !TIER01_KERNEL_CONTRACTS.has(c));
    }
    default:
      return false;
  }
}

export function checkSchemaVersion(manifests, rustFiles) {
  const errors = [];
  for (const { relPath, text } of manifests) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      errors.push(`${relPath}: invalid JSON (${err.message})`);
      continue;
    }
    const spaceApp = parsed.spaceApp;
    if (!spaceApp || typeof spaceApp !== 'object' || Array.isArray(spaceApp)) {
      errors.push(`${relPath}: package.json missing 'spaceApp' metadata block`);
      continue;
    }
    const requireShippedI18n = relPath.startsWith('apps/builtin/');
    if (spaceApp.schemaVersion !== 1) {
      errors.push(`${relPath}: package.json spaceApp.schemaVersion must be 1, got ${JSON.stringify(spaceApp.schemaVersion)}`);
    }
    if (Object.prototype.hasOwnProperty.call(spaceApp, 'accent')) {
      errors.push(`${relPath}: deprecated spaceApp.accent field is forbidden`);
    }
    validateLocalizedTextObj(spaceApp.displayName, 'spaceApp.displayName', relPath, errors, requireShippedI18n);
    if (Object.prototype.hasOwnProperty.call(spaceApp, 'description')) {
      validateLocalizedTextObj(spaceApp.description, 'spaceApp.description', relPath, errors, requireShippedI18n);
    } else if (requireShippedI18n) {
      errors.push(`${relPath}: shipped distribution manifest must declare localized spaceApp.description`);
    }
    if (
      typeof spaceApp.icon !== 'string' ||
      !spaceApp.icon.trim() ||
      spaceApp.icon.includes('..') ||
      spaceApp.icon.startsWith('/') ||
      !/\.(svg|png|webp|jpg|jpeg|gif)$/i.test(spaceApp.icon.trim())
    ) {
      errors.push(`${relPath}: package.json spaceApp.icon must be a safe relative image path (.svg/.png/.webp/.jpg/.gif)`);
    }
    if (text.includes('sys.home@1:agent')) {
      errors.push(`${relPath}: deprecated sys.home@1:agent capability is forbidden`);
    }
    const unitList = Array.isArray(spaceApp.units) ? spaceApp.units : [spaceApp];
    for (const u of unitList) {
      if (!u || typeof u !== 'object') continue;
      if (Object.prototype.hasOwnProperty.call(u, 'storage')) {
        errors.push(`${relPath}: legacy 'storage' block is forbidden; declare parameterized 'vfs:mount' capabilities instead`);
      }
      if (Array.isArray(u.capabilities)) {
        for (const cap of u.capabilities) {
          if (!cap || typeof cap !== 'object') continue;
          if (isTier2ManifestCapability(cap)) {
            validateLocalizedTextObj(cap.reason, `capability '${cap.id}'.reason`, relPath, errors, requireShippedI18n);
          } else if (Object.prototype.hasOwnProperty.call(cap, 'reason')) {
            validateLocalizedTextObj(cap.reason, `capability '${cap.id}'.reason`, relPath, errors, requireShippedI18n);
          }
        }
      }
      if (Array.isArray(u.actions)) {
        for (const act of u.actions) {
          if (act && typeof act === 'object') {
            validateLocalizedTextObj(act.description, `action '${act.id ?? ''}'.description`, relPath, errors, requireShippedI18n);
          }
        }
      }
    }
  }
  for (const { relPath, text } of rustFiles) {
    const clean = stripRustTestsAndComments(text);
    for (const m of clean.matchAll(/\bschema_version\s*(?::(?!=)|=)\s*([0-9][0-9_]*)\b/g)) {
      const value = Number(m[1].replaceAll('_', ''));
      if (value !== 1) {
        errors.push(`${relPath}: non-test schema_version literal must be 1, got ${m[1]}`);
      }
    }
    if (relPath !== 'crates/gui-bridge/src/frb_generated.rs' && clean.includes('sys.home@1:agent')) {
      errors.push(`${relPath}: deprecated sys.home@1:agent capability is forbidden in Rust`);
    }
  }
  return errors;
}

function extractArbPlaceholders(template) {
  const names = new Set();
  let depth = 0;
  let start = -1;
  for (let i = 0; i < template.length; i += 1) {
    const ch = template[i];
    if (ch === '{') {
      if (depth === 0) start = i + 1;
      depth += 1;
    } else if (ch === '}') {
      if (depth > 0) {
        depth -= 1;
        if (depth === 0 && start !== -1) {
          const inner = template.slice(start, i);
          const head = inner.split(',')[0].trim();
          if (head) names.add(head);
          start = -1;
        }
      }
    }
  }
  return [...names].sort();
}

function extractTsLocaleKeys(text) {
  // Strip comments and look inside top-level exported `... = { ... };` object literal.
  const stripped = text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '');
  const eqBrace = stripped.search(/=\s*\{/);
  if (eqBrace === -1) return null;
  const openIdx = stripped.indexOf('{', eqBrace);
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let templateExprDepth = 0;
  const keys = [];
  let token = '';
  let i = openIdx;
  while (i < stripped.length) {
    const ch = stripped[i];
    const next = stripped[i + 1];
    if (inSingle || inDouble) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if ((inSingle && ch === "'") || (inDouble && ch === '"')) {
        inSingle = false;
        inDouble = false;
      }
      i += 1;
      continue;
    }
    if (inTemplate) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '$' && next === '{') {
        templateExprDepth += 1;
        i += 2;
        continue;
      }
      if (ch === '}' && templateExprDepth > 0) {
        templateExprDepth -= 1;
        i += 1;
        continue;
      }
      if (ch === '`' && templateExprDepth === 0) {
        inTemplate = false;
      }
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      i += 1;
      continue;
    }
    if (ch === '`') {
      inTemplate = true;
      i += 1;
      continue;
    }
    if (ch === '{' || ch === '(' || ch === '[') {
      if (depth === 1 && ch === '[' && token === '') {
        const closeBracket = stripped.indexOf(']', i);
        if (closeBracket !== -1) {
          const bracketKey = stripped.slice(i, closeBracket + 1).replace(/\s+/g, '');
          const after = stripped.slice(closeBracket + 1).trimStart();
          if (after.startsWith(':')) keys.push(bracketKey);
        }
      }
      depth += 1;
      token = '';
      i += 1;
      continue;
    }
    if (ch === '}' || ch === ')' || ch === ']') {
      depth -= 1;
      token = '';
      if (depth === 0 && ch === '}') break;
      i += 1;
      continue;
    }
    if (depth === 1) {
      if (/[A-Za-z0-9_$]/.test(ch)) {
        token += ch;
      } else if (ch === ':' && token.length > 0) {
        keys.push(token);
        token = '';
      } else if (!/\s/.test(ch)) {
        token = '';
      }
    }
    i += 1;
  }
  return keys;
}

export function checkI18nAndFlutterText({ enArbText, zhArbText, appLocales, dartFiles }) {
  const errors = [];
  const enArb = JSON.parse(enArbText);
  const zhArb = JSON.parse(zhArbText);
  const enKeys = Object.keys(enArb).filter((k) => !k.startsWith('@')).sort();
  const zhKeys = Object.keys(zhArb).filter((k) => !k.startsWith('@')).sort();
  const enSet = new Set(enKeys);
  const zhSet = new Set(zhKeys);

  for (const k of enKeys) {
    if (!zhSet.has(k)) errors.push(`app_zh.arb missing key '${k}' present in app_en.arb`);
  }
  for (const k of zhKeys) {
    if (!enSet.has(k)) errors.push(`app_en.arb missing key '${k}' present in app_zh.arb`);
  }
  for (const k of enKeys) {
    if (!zhSet.has(k)) continue;
    const enPh = extractArbPlaceholders(String(enArb[k]));
    const zhPh = extractArbPlaceholders(String(zhArb[k]));
    if (JSON.stringify(enPh) !== JSON.stringify(zhPh)) {
      errors.push(`ARB placeholder mismatch for '${k}': en=${JSON.stringify(enPh)} zh=${JSON.stringify(zhPh)}`);
    }
  }

  for (const { appId, enText, zhText } of appLocales) {
    if (!enText || !zhText) {
      errors.push(`sys-apps/${appId}: missing en.ts or zh.ts locale file`);
      continue;
    }
    const ek = extractTsLocaleKeys(enText);
    const zk = extractTsLocaleKeys(zhText);
    if (!ek || !zk) {
      errors.push(`sys-apps/${appId}: failed to parse top-level keys in locales/{en,zh}.ts`);
      continue;
    }
    const es = new Set(ek);
    const zs = new Set(zk);
    for (const k of ek) {
      if (!zs.has(k)) errors.push(`sys-apps/${appId}/src/locales/zh.ts missing key '${k}'`);
    }
    for (const k of zk) {
      if (!es.has(k)) errors.push(`sys-apps/${appId}/src/locales/en.ts missing key '${k}'`);
    }
  }

  for (const { relPath, text } of dartFiles) {
    // Match Text('...') or Text("...") while allowing pure l10n wrappers like '${l10n.foo} ($bar)'
    const re = /\bText\(\s*(?:const\s+)?(['"])((?:\\.|(?!\1)[^\\])*)\1/g;
    for (const m of text.matchAll(re)) {
      const lit = m[2];
      const withoutInterpolations = lit.replace(/\$\{[^}]*\}/g, '').replace(/\$[A-Za-z_][A-Za-z0-9_]*/g, '');
      const hasProseOutsideInterp = /[A-Za-z\u4e00-\u9fff]{2,}/.test(withoutInterpolations);
      const usesL10n = /\$\{?l10n\./.test(lit);
      if (hasProseOutsideInterp || (!usesL10n && /[A-Za-z\u4e00-\u9fff]/.test(lit))) {
        const line = text.slice(0, m.index).split('\n').length;
        errors.push(`${relPath}:${line}: hardcoded Text literal found; move string to ARB l10n`);
      }
    }
  }
  return errors;
}

export function checkKaniAuthenticityAndParity(rustFiles, miseTomlText) {
  const errors = [];
  const kaniCrates = new Set();
  const stubPattern = /\b(?:fn\s+model_[a-zA-Z0-9_]*|enum\s+Stub[a-zA-Z0-9_]*|struct\s+Stub[a-zA-Z0-9_]*)\b/;

  for (const file of rustFiles) {
    const clean = stripRustTestsAndComments(file.text);
    const hasKaniProof = /#\[\s*kani::proof\s*\]/.test(clean);
    const isKaniFile = file.relPath.endsWith('kani_proofs.rs') || hasKaniProof;
    if (!isKaniFile) continue;

    if (hasKaniProof && file.crateName) {
      kaniCrates.add(file.crateName);
    }

    const lines = clean.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      if (stubPattern.test(lines[i])) {
        errors.push(
          `${file.relPath}:${i + 1}: Kani proof must verify real production functions directly, not shadow stub/model (${lines[i].trim()})`,
        );
      }
    }
  }

  const kaniSectionMatch = miseTomlText.match(/\[tasks\.check-kani\][\s\S]*?(?=\n\[|$)/);
  const kaniSection = kaniSectionMatch ? kaniSectionMatch[0] : '';
  const usesKaniRunner = /verification\/kani\/run\.mjs/.test(kaniSection);
  for (const crateName of [...kaniCrates].sort()) {
    const escaped = crateName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const directFlag = new RegExp(`cargo\\s+kani\\s+-p\\s+${escaped}\\b`);
    const runnerArg = new RegExp(`(?:\\s|["'])${escaped}(?::[a-z0-9_-]+)*(?=[\\s"']|$)`);
    if (!directFlag.test(kaniSection) && !(usesKaniRunner && runnerArg.test(kaniSection))) {
      errors.push(
        `mise.toml [tasks.check-kani] is missing '${crateName}' even though ${crateName} defines #[kani::proof] harnesses`,
      );
    }
  }
  return errors;
}

export function checkWasmTestParity(rustFiles, integrationTestFiles, miseTomlText, ciYmlText = null) {
  const errors = [];
  const wasmLibCrates = new Set();
  const wasmIntegrationCrates = new Set();
  const attrRe = /#\[\s*(?:wasm_bindgen_test::)?wasm_bindgen_test(?:\s*\([^)]*\))?\s*\]/;

  for (const file of rustFiles) {
    if (file.crateName && attrRe.test(file.text)) {
      wasmLibCrates.add(file.crateName);
    }
  }
  for (const file of integrationTestFiles) {
    if (file.crateName && attrRe.test(file.text)) {
      wasmIntegrationCrates.add(file.crateName);
    }
  }

  const checkTargetText = (label, sectionText) => {
    const cargoTestLine = sectionText
      .split('\n')
      .find(
        (line) =>
          (/cargo\s+test\b/.test(line) || /verification\/wasm\/run-tests\.mjs\b/.test(line)) &&
          /wasm32-unknown-unknown/.test(line),
      );
    if (!cargoTestLine) {
      errors.push(`${label} is missing a wasm32-unknown-unknown test invocation`);
      return;
    }
    const usesWorkspace = /--workspace\b/.test(cargoTestLine);
    if (!usesWorkspace) {
      for (const crateName of [...wasmLibCrates].sort()) {
        const pkgRe = new RegExp(`(?:-p|--package)\\s+${crateName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
        if (!pkgRe.test(cargoTestLine)) {
          errors.push(
            `${label} is missing '-p ${crateName}' even though ${crateName} defines #[wasm_bindgen_test] unit tests`,
          );
        }
      }
    }
    if (wasmIntegrationCrates.size > 0 && !/--tests\b/.test(cargoTestLine)) {
      errors.push(
        `${label} must include '--tests' because integration tests define #[wasm_bindgen_test] in: ${[...wasmIntegrationCrates].sort().join(', ')}`,
      );
    }
  };

  const wasmSectionMatch = miseTomlText.match(/\[tasks\.check-wasm\][\s\S]*?(?=\n\[|$)/);
  checkTargetText('mise.toml [tasks.check-wasm]', wasmSectionMatch ? wasmSectionMatch[0] : '');

  if (ciYmlText !== null) {
    const ciLines = ciYmlText.split('\n');
    const startIdx = ciLines.findIndex((line) => /^  check-wasm:\s*$/.test(line));
    let ciSection = '';
    if (startIdx !== -1) {
      let endIdx = ciLines.length;
      for (let i = startIdx + 1; i < ciLines.length; i += 1) {
        if (/^  [a-z0-9_-]+:\s*$/.test(ciLines[i])) {
          endIdx = i;
          break;
        }
      }
      ciSection = ciLines.slice(startIdx, endIdx).join('\n');
    }
    checkTargetText('.github/workflows/ci.yml check-wasm', ciSection);
  }
  return errors;
}

export function checkAuthzNoWildcardAllow(rustFiles) {
  const errors = [];
  const authzFnRe = /\bfn\s+(evaluate_base_write_policy|check_base_write_policy|can_user_edit_object|has_domain_mount|verify_ephemeral_sig|check_epoch_and_cap|ensure_governable_space|ensure_domains_any|ensure_security_action)\b/g;

  for (const file of rustFiles) {
    const clean = stripRustTestsAndComments(file.text);
    for (const match of clean.matchAll(authzFnRe)) {
      const fnName = match[1];
      const braceStart = clean.indexOf('{', match.index);
      if (braceStart === -1) continue;
      let depth = 0;
      let braceEnd = braceStart;
      for (let i = braceStart; i < clean.length; i += 1) {
        if (clean[i] === '{') depth += 1;
        else if (clean[i] === '}') {
          depth -= 1;
          if (depth === 0) {
            braceEnd = i;
            break;
          }
        }
      }
      const body = clean.slice(braceStart, braceEnd + 1);
      if (/\b_\s*=>\s*(?:true|Ok\(\(\)\))\b/.test(body)) {
        errors.push(
          `${file.relPath}: authorization function '${fnName}' must be fail-closed and exhaustive (wildcard '_ => true' / '_ => Ok(())' is forbidden)`,
        );
      }
    }
  }
  return errors;
}

export function checkConstantTimeSecretCompareInCeremonies(rustFiles) {
  const errors = [];
  const secretIdentRe = /\b[a-z0-9_]*(?:secret|token|mac|commitment|preimage)[a-z0-9_]*\b/i;
  const eqCompareRe = /([a-zA-Z0-9_().]+)\s*(?:==|!=)\s*([a-zA-Z0-9_().]+)/g;

  for (const file of rustFiles) {
    if (!file.relPath.endsWith('/ceremony.rs') && !file.relPath.endsWith('/ceremonies.rs')) {
      continue;
    }
    const clean = stripRustTestsAndComments(file.text);
    const lines = clean.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      for (const m of line.matchAll(eqCompareRe)) {
        const lhs = m[1];
        const rhs = m[2];
        // Ignore Option/length/non-secret metadata checks like `secret.len() == 32` or `is_none()`
        if (
          /\.len\(\)$/.test(lhs) ||
          /^\d+$/.test(rhs) ||
          /^(?:None|Some|true|false)$/.test(rhs) ||
          /^(?:None|Some|true|false)$/.test(lhs)
        ) {
          continue;
        }
        if (secretIdentRe.test(lhs) || secretIdentRe.test(rhs)) {
          errors.push(
            `${file.relPath}:${i + 1}: ceremony secret/MAC comparison must use constant-time ct_eq helper instead of '${m[0]}'`,
          );
        }
      }
    }
  }
  return errors;
}

function stripDartComments(text) {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '');
}

export const GUI_SRC_LAYER_DAG = {
  bridge: ['rust'],
  state: ['rust', 'bridge'],
  ui: ['rust', 'bridge', 'state'],
  runtime: ['rust', 'bridge', 'state', 'ui'],
  host: ['rust', 'bridge', 'state', 'runtime'],
  compositor: ['host', 'runtime', 'ui'],
  app_root: ['rust', 'bridge', 'state', 'ui', 'runtime', 'host', 'compositor'],
};

function resolveGuiSrcRelativeLayer(relPath, importPath) {
  if (!importPath || importPath.startsWith('dart:') || importPath.startsWith('package:')) {
    return null;
  }
  const srcPrefix = 'apps/gui/lib/src/';
  if (!relPath.startsWith(srcPrefix)) return null;
  const fromSegments = relPath.slice(srcPrefix.length).split('/');
  fromSegments.pop(); // file name
  for (const seg of importPath.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (fromSegments.length === 0) return null;
      fromSegments.pop();
    } else {
      fromSegments.push(seg);
    }
  }
  if (fromSegments.length === 0) return null;
  return {
    layer: fromSegments[0],
    subpath: fromSegments.join('/'),
  };
}

export function checkGuiLayerDag(dartFiles) {
  const errors = [];
  const srcPrefix = 'apps/gui/lib/src/';
  const importRe = /^\s*(?:import|export)\s+['"]([^'"]+)['"]/gm;

  for (const { relPath, text } of dartFiles) {
    const code = stripDartComments(text);

    // Enforce full acyclic layer DAG across apps/gui/lib/src/* directories.
    if (relPath.startsWith(srcPrefix)) {
      const rest = relPath.slice(srcPrefix.length);
      const slashIdx = rest.indexOf('/');
      if (slashIdx !== -1) {
        const srcLayer = rest.slice(0, slashIdx);
        const allowedDeps = GUI_SRC_LAYER_DAG[srcLayer];
        if (allowedDeps) {
          const allowedSet = new Set(allowedDeps);
          for (const m of code.matchAll(importRe)) {
            const target = resolveGuiSrcRelativeLayer(relPath, m[1]);
            if (!target || target.layer === srcLayer) continue;
            if (!allowedSet.has(target.layer)) {
              errors.push(
                `${relPath}: ${srcLayer}/ must not depend on ${target.layer}/ (violates acyclic GUI layer DAG: ${target.subpath})`,
              );
            }
            if (srcLayer === 'compositor' && target.layer === 'ui' && !target.subpath.startsWith('ui/theme/')) {
              errors.push(
                `${relPath}: compositor/ may only import ui/theme/ from ui/ (got ${target.subpath})`,
              );
            }
          }
        }
      }
    }

    if (relPath.startsWith('apps/gui/lib/src/host/')) {
      if (/import\s+['"][^'"]*(?:compositor|app_root)\//.test(code)) {
        errors.push(`${relPath}: host/ must not depend on compositor/ or app_root/`);
      }
      if (relPath.endsWith('host_trusted_overlay.dart') && (code.includes('sys.agent') || code.includes('_agentOpen'))) {
        errors.push(`${relPath}: host_trusted_overlay.dart must not hardcode single-app drawer or agent state`);
      }
    }
    if (relPath.startsWith('apps/gui/lib/src/compositor/')) {
      if (/import\s+['"][^']*rust\//.test(code)) {
        errors.push(`${relPath}: compositor/ must never import rust/ FRB bindings directly (use host/trusted_host_gateway.dart)`);
      }
      if (/import\s+['"][^']*host\/(?!trusted_host_gateway\.dart)/.test(code)) {
        errors.push(`${relPath}: compositor/ may only import host/trusted_host_gateway.dart from host/`);
      }
      if (/import\s+['"][^']*ui\/screens\//.test(code)) {
        errors.push(`${relPath}: compositor/ must never import ui/screens/`);
      }
      if (/\bBspTree\b|sys\.(?:agent|files|chat|markdown|text-editor)/.test(code)) {
        errors.push(`${relPath}: compositor/ must remain layout- and app-agnostic (no BspTree or single-app branches)`);
      }
      if (relPath.endsWith('compositor_stage_web.dart')) {
        if (!code.includes("'allow-scripts'") && !code.includes('"allow-scripts"')) {
          errors.push(`${relPath}: must configure sandbox 'allow-scripts'`);
        }
        if (code.includes('allow-same-origin')) {
          errors.push(`${relPath}: must NEVER enable allow-same-origin on Web opaque iframes`);
        }
        if (code.includes('document.write')) {
          errors.push(`${relPath}: must NEVER call document.write()`);
        }
      }
      if (relPath.endsWith('stage_page.dart')) {
        if (!code.includes("frame-src 'none'")) {
          errors.push(`${relPath}: Web child CSP must include frame-src 'none'`);
        }
        if (code.includes("child-src 'none'")) {
          errors.push(`${relPath}: Web child CSP must NOT set child-src 'none' (breaks isolated blob workers)`);
        }
        if (code.includes('document.write')) {
          errors.push(`${relPath}: must NEVER use document.write()`);
        }
      }
    }
  }
  return errors;
}

export function checkCapabilityAndBoundaryInvariants({
  manifests,
  rustFiles,
  dartFiles,
  forbiddenExistingPaths = [],
}) {
  const errors = [];

  for (const relPath of forbiddenExistingPaths) {
    errors.push(`Forbidden legacy file must remain deleted: ${relPath}`);
  }

  const forbiddenRustSymbols = [
    'sync_personal_state',
    'CatalogSourceCache',
    'list_catalog_packages',
    'CAP_INTENT_SET_WALLPAPER',
    'CAP_SPACES_MOUNT_FILES',
    'CAP_SPACES_MOUNT_APPS',
    'CAP_SPACES_MOUNT_OWN_DATA',
    'CAP_MEMBERS_READ',
    'CAP_MEMBERS_MANAGE',
    'SelfProfileFile',
    'SelfProfileWire',
    'ActionSpec',
    'CAP_ACTIONS_INVOKE',
    'SysServiceBackground',
    'VfsMountScope',
    'VfsMountPartition',
    'EtcMemberAliases',
    'validate_capability_mutual_exclusion',
    'HTTP_HOST_APPROVALS_PATH',
    'HttpHostApprovalsDoc',
    'proc_approve_http_host',
    'proc_grant_mount',
    'proc_grant_space_mount',
    'proc_revoke_mount',
    'media_sanitize_raster',
    'media_read_safe_image',
    'proc_check_security_action',
    'pkg_list_installed',
    'pkg_inspect_source',
    'pkg_install_from_source',
    'pkg_update_if_not_expanded',
    'pkg_uninstall',
    'bindings_list',
    'bindings_set',
    'bindings_clear',
    'members_list_grants',
    'members_create_invitation',
    'members_revoke_grant',
    'members_set_role',
    'members_remove_member',
    'members_transfer_ownership',
    'host_get_asset_meta',
    'host_read_asset_range',
    'host_set_asset_bytes',
    'host_clear_asset',
    'PortalHostAsset',
    'CAP_INTENT_SET_HOST_ASSET',
    'HostAssetSourceInfo',
    'sys_inspect_host_asset_source',
    'sys_commit_host_asset_from_vfs',
    'MEMBER_ALIASES_PATH',
    'MemberAliasesFile',
    'members_list',
    'get_self_profile',
    'set_self_profile',
    'members_get_self_profile',
    'members_set_self_profile',
    'members_set_space_profile',
    'members_set_alias',
    'backfill_default_profile_for_space',
    'SpaceScope',
    'SpaceTreeNodeKind',
    'DomainKind',
    'PackageAvailabilityScope',
    'AppMountSpec',
    'merge_app_data_conflicts',
  ];
  for (const { relPath, text } of rustFiles) {
    const code = stripRustTestsAndComments(text);
    for (const sym of forbiddenRustSymbols) {
      if (new RegExp(`\\b${sym}\\b`).test(code)) {
        errors.push(
          `${relPath}: legacy symbol '${sym}' is forbidden in production Rust`,
        );
      }
    }
  }

  for (const { relPath, text } of manifests) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      continue;
    }
    const spaceApp = parsed?.spaceApp;
    if (!spaceApp || typeof spaceApp !== 'object') continue;
    if (Object.prototype.hasOwnProperty.call(spaceApp, 'scope')) {
      errors.push(`${relPath}: legacy spaceApp.scope is forbidden; all apps are unified without space/home scope`);
    }
    let hasRawRootStorage = false;
    let hasHostControlPlane = false;

    const inspectUnitObj = (unitObj) => {
      if (!unitObj || typeof unitObj !== 'object') return;
      if (Object.prototype.hasOwnProperty.call(unitObj, 'actions')) {
        errors.push(`${relPath}: legacy 'actions' block is forbidden`);
      }
      if (Array.isArray(unitObj.provides)) {
        for (const p of unitObj.provides) {
          if (typeof p === 'string' && (p.startsWith('kernel.') || p === 'kernel')) {
            errors.push(`${relPath}: package provides cannot claim reserved kernel contract '${p}'`);
          }
        }
      }
      const caps = unitObj.capabilities;
      if (!Array.isArray(caps)) return;
      for (const c of caps) {
        if (typeof c === 'string') {
          errors.push(`${relPath}: legacy string capability '${c}' is forbidden; use three-plane capability objects`);
          continue;
        }
        if (!c || typeof c !== 'object' || typeof c.id !== 'string') continue;
        if (!THREE_PLANE_CAP_IDS.has(c.id)) {
          errors.push(`${relPath}: unknown or legacy capability id '${c.id}' is forbidden; migrate to three-plane capability schema`);
          continue;
        }
        for (const flatKey of LEGACY_FLAT_CAP_ARG_KEYS) {
          if (flatKey in c) {
            errors.push(`${relPath}: capability '${c.id}' must place parameter '${flatKey}' inside 'arguments'`);
          }
        }
        const args = getCapabilityArgs(c);
        if (c.id === 'vfs:local') {
          hasRawRootStorage = true;
        } else if (c.id === 'vfs:mount') {
          for (const legacyKey of ['scope', 'node', 'partition', 'subpath', 'mountPoint', 'personalOnly']) {
            if (legacyKey in args) {
              errors.push(`${relPath}: legacy vfs:mount argument '${legacyKey}' is forbidden; use only { path, mode }`);
            }
          }
          const rawPath = args.path === undefined ? '/' : args.path;
          if (typeof rawPath !== 'string' || !rawPath.startsWith('/')) {
            errors.push(`${relPath}: vfs:mount path must be an absolute VFS path starting with '/'`);
          } else {
            const normPath = rawPath.length > 1 ? rawPath.replace(/\/+$/, '') : '/';
            if (normPath === '/' || normPath === '/data') {
              hasRawRootStorage = true;
            }
          }
          if (args.mode !== undefined && args.mode !== 'ro' && args.mode !== 'rw') {
            errors.push(`${relPath}: vfs:mount mode must be 'ro' or 'rw'`);
          }
        } else if (c.id === 'srv:connect') {
          const contracts = Array.isArray(args.contracts) ? args.contracts : [];
          for (const contract of contracts) {
            if (contract === 'kernel.wm@1' || contract === 'kernel.domains.governance@1') {
              hasHostControlPlane = true;
            }
          }
        }
      }
    };

    inspectUnitObj(spaceApp);
    if (Array.isArray(spaceApp.units)) {
      for (const unit of spaceApp.units) {
        inspectUnitObj(unit);
      }
    }

    if (hasRawRootStorage && hasHostControlPlane) {
      errors.push(`${relPath}: privilege isolation violation: cannot combine raw root storage access with host control-plane capabilities`);
    }
  }

  const forbiddenDartSymbols = [
    'syncPersonalState',
    'listCatalogPackages',
    'hostGetWallpaperInfo',
    'sysCommitWallpaperFromVfs',
    'capIntentSetWallpaper',
    'capCompositor',
    'showDynamicMountGrant',
    'showHttpHostApproval',
    'procGrantMount',
    'procGrantSpaceMount',
    'procRevokeMount',
    'procApproveHttpHost',
    'mediaSanitizeRaster',
    'mediaReadSafeImage',
    'procCheckSecurityAction',
    'pkgListInstalled',
    'pkgInspectSource',
    'pkgInstallFromSource',
    'pkgUpdateIfNotExpanded',
    'pkgUninstall',
    'bindingsList',
    'bindingsSet',
    'bindingsClear',
    'membersListGrants',
    'membersCreateInvitation',
    'membersRevokeGrant',
    'membersSetRole',
    'membersRemoveMember',
    'membersTransferOwnership',
    'hostGetAssetMeta',
    'hostReadAssetRange',
    'hostSetAssetBytes',
    'hostClearAsset',
  ];
  for (const { relPath, text } of dartFiles) {
    const code = stripDartComments(text)
      .replace(/'(?:\\.|[^'\\])*'/g, "''")
      .replace(/"(?:\\.|[^"\\])*"/g, '""');
    for (const sym of forbiddenDartSymbols) {
      if (new RegExp(`\\b${sym}\\b`).test(code)) {
        errors.push(
          `${relPath}: legacy symbol '${sym}' is forbidden in Dart host code`,
        );
      }
    }
    if (
      relPath.startsWith('apps/gui/lib/src/runtime/') ||
      relPath.startsWith('apps/gui/lib/src/host/')
    ) {
      if (/if\s*\([^)]*\bisPersonal\b[^)]*\)[\s\S]{0,160}throw\b/.test(code)) {
        errors.push(
          `${relPath}: must not enforce personal-space invite/permission guards in Dart (enforce in kernel)`,
        );
      }
    }
  }

  return errors;
}

export function checkWebSandbox(stageWebText, stagePageText, webHeadersText = null) {
  const errors = [];
  const webCode = stripDartComments(stageWebText);
  const pageCode = stripDartComments(stagePageText);
  if (!webCode.includes("'allow-scripts'") && !webCode.includes('"allow-scripts"')) {
    errors.push('compositor_stage_web.dart must configure sandbox "allow-scripts"');
  }
  if (webCode.includes('allow-same-origin')) {
    errors.push('compositor_stage_web.dart must NEVER enable allow-same-origin');
  }
  if (webCode.includes('document.write')) {
    errors.push('compositor_stage_web.dart must NEVER call document.write()');
  }
  if (!pageCode.includes("frame-src 'none'")) {
    errors.push("stage_page.dart must set frame-src 'none' in Web child CSP");
  }
  if (pageCode.includes("child-src 'none'")) {
    errors.push("stage_page.dart must NOT set child-src 'none' in Web child CSP");
  }
  if (webHeadersText !== null) {
    const headerLines = webHeadersText
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('#'))
      .join('\n');
    if (!headerLines.includes("frame-src 'none'")) {
      errors.push("apps/gui/web/_headers must enforce frame-src 'none' in host CSP");
    }
    if (headerLines.includes("child-src 'none'")) {
      errors.push("apps/gui/web/_headers must NOT set child-src 'none' in host CSP");
    }
    if (!headerLines.includes("frame-ancestors 'none'")) {
      errors.push("apps/gui/web/_headers must enforce frame-ancestors 'none' in host CSP");
    }
    if (!headerLines.includes('X-Content-Type-Options: nosniff')) {
      errors.push('apps/gui/web/_headers must set X-Content-Type-Options: nosniff');
    }
  }
  return errors;
}

function snakeToCamel(snake) {
  return snake.replace(/_([a-z0-9])/g, (_, ch) => ch.toUpperCase());
}

export function checkGeneratedDrift({ rustApiTexts, frbGeneratedRustText, frbDartApiTexts, distDirExists, appIds, distAppIds }) {
  const errors = [];
  const fnNames = [];
  for (const text of rustApiTexts) {
    const clean = stripRustTestsAndComments(text);
    for (const m of clean.matchAll(/pub\s+(?:async\s+)?fn\s+([a-z0-9_]+)\s*\(/g)) {
      fnNames.push(m[1]);
    }
  }
  const combinedDart = frbDartApiTexts.join('\n');
  for (const snake of fnNames) {
    if (!frbGeneratedRustText.includes(snake)) {
      errors.push(`FRB drift: Rust fn '${snake}' missing from crates/gui-bridge/src/frb_generated.rs (run mise run frb-gen)`);
    }
    const camel = snakeToCamel(snake);
    if (!combinedDart.includes(camel)) {
      errors.push(`FRB drift: Dart fn '${camel}' (from '${snake}') missing from apps/gui/lib/src/rust/ (run mise run frb-gen)`);
    }
  }
  if (distDirExists) {
    const distSet = new Set(distAppIds);
    for (const id of appIds) {
      if (!distSet.has(id)) {
        errors.push(`sys-apps dist drift: missing built bundle crates/sys-apps/dist/${id}/ (run mise run build-sys-apps)`);
      }
    }
  }
  return errors;
}

export function checkBrandDecoupling({ brandJsonText, rustFiles, dartFiles, frontendFiles }) {
  const errors = [];
  if (!brandJsonText) return errors;
  let brand;
  try {
    brand = JSON.parse(brandJsonText);
  } catch (err) {
    errors.push(`brand.json: invalid JSON (${err.message})`);
    return errors;
  }
  const tokens = Array.from(
    new Set(
      [brand.slug, brand.name]
        .filter((s) => typeof s === 'string' && s.trim().length >= 3)
        .map((s) => s.trim()),
    ),
  );
  if (tokens.length === 0) return errors;
  const escaped = tokens.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const brandRe = new RegExp(`(?:${escaped.join('|')})`, 'i');

  for (const { relPath, text } of rustFiles) {
    if (relPath === 'crates/gui-bridge/src/frb_generated.rs') continue;
    const clean = stripRustTestsAndComments(text);
    if (brandRe.test(clean)) {
      errors.push(`${relPath}: production Rust code must remain brand-neutral (found commercial brand token from brand.json)`);
    }
  }
  for (const { relPath, text } of dartFiles) {
    if (relPath === 'apps/gui/lib/src/brand_config.g.dart') continue;
    const clean = stripDartComments(text);
    if (brandRe.test(clean)) {
      errors.push(`${relPath}: host Dart code must remain brand-neutral (read BrandConfig from brand_config.g.dart instead)`);
    }
  }
  for (const { relPath, text } of frontendFiles) {
    if (brandRe.test(text)) {
      errors.push(`${relPath}: SDK and built-in app code must remain brand-neutral (use spacekernel / sys.* instead)`);
    }
  }
  return errors;
}

export function checkApplicationParity({ rustFiles, dartFiles, frontendFiles }) {
  const errors = [];
  const bundledAppIdRe = /['"]sys\.(?:workbench|files|chat|members|app-store|terminal|markdown|text-editor|media-viewer|agent|settings)['"]/;

  const rustParityRules = [
    { re: /\bbuilt_in\b|\bis_built_in\b/, msg: 'dual-track built_in privilege flag is forbidden' },
    { re: /\bis_reserved_system_package\b/, msg: 'reserved system package prefix check is forbidden' },
    { re: /PackageInstallStatus(?:Kind|Dto)?::BuiltIn\b/, msg: 'PackageInstallStatus::BuiltIn privilege variant is forbidden' },
    { re: /PackageRef::BuiltIn\b/, msg: 'PackageRef::BuiltIn is forbidden; use PackageRef::Bundled provenance' },
    { re: /StorageItemCategory(?:Dto)?::ChatMedia\b|\bchat_media_bytes\b/, msg: 'app-specific ChatMedia storage category is forbidden; use AppData' },
    { re: bundledAppIdRe, msg: 'hardcoded bundled app ID is forbidden in kernel/bridge/shell production code' },
  ];
  for (const { relPath, text } of rustFiles) {
    if (relPath === 'crates/gui-bridge/src/frb_generated.rs') continue;
    if (
      !relPath.startsWith('crates/space-os/src/') &&
      !relPath.startsWith('crates/gui-bridge/src/') &&
      !relPath.startsWith('crates/space-shell/src/')
    ) {
      continue;
    }
    const clean = stripRustTestsAndComments(text);
    for (const rule of rustParityRules) {
      if (rule.re.test(clean)) {
        errors.push(`${relPath}: application parity violation (${rule.msg})`);
      }
    }
  }

  const dartParityRules = [
    { re: /\bbuiltIn\b/, msg: 'dual-track builtIn privilege flag is forbidden' },
    { re: /PackageInstallStatusDto\.builtIn\b/, msg: 'PackageInstallStatusDto.builtIn privilege variant is forbidden' },
    { re: /\bPackageUseBuiltInFallback\b/, msg: 'PackageUseBuiltInFallback special path is forbidden' },
    { re: /StorageItemCategoryDto\.chatMedia\b|\bchatMediaBytes\b/, msg: 'app-specific chatMedia storage category is forbidden; use appData' },
    { re: bundledAppIdRe, msg: 'hardcoded bundled app ID is forbidden in host/compositor Dart code' },
  ];
  for (const { relPath, text } of dartFiles) {
    if (!relPath.startsWith('apps/gui/lib/src/') || relPath.startsWith('apps/gui/lib/src/rust/')) {
      continue;
    }
    const clean = stripDartComments(text);
    for (const rule of dartParityRules) {
      if (rule.re.test(clean)) {
        errors.push(`${relPath}: application parity violation (${rule.msg})`);
      }
    }
  }

  const feParityRules = [
    {
      re: /\bPKG_(?:WORKBENCH|FILES|CHAT|MEMBERS|APP_STORE|TERMINAL|MARKDOWN|TEXT_EDITOR|MEDIA_VIEWER|AGENT|SETTINGS)\b/,
      msg: 'hardcoded bundled PKG_* constant is forbidden',
    },
    { re: /\bBUILTIN_ACCENTS\b|\bBuiltinFallbackGlyph\b/, msg: 'built-in icon/accent lookup table is forbidden' },
    { re: /\bbuiltIn\b|['"]BuiltIn['"]|['"]builtin['"]/, msg: 'dual-track builtIn/BuiltIn/builtin privilege branch is forbidden' },
    { re: /\bchatMediaBytes\b|['"]chat_media['"]/, msg: 'app-specific chatMedia storage category is forbidden; use appData' },
  ];
  const feNoBundledIdPrefixes = [
    'packages/sdk/src/',
    'packages/ui/src/',
    'apps/builtin/app-store/src/',
    'apps/builtin/workbench/src/',
  ];
  const feParityPrefixes = [
    ...feNoBundledIdPrefixes,
    'apps/builtin/settings/src/',
  ];
  for (const { relPath, text } of frontendFiles) {
    if (!feParityPrefixes.some((p) => relPath.startsWith(p))) continue;
    const clean = stripDartComments(text);
    for (const rule of feParityRules) {
      if (rule.re.test(clean)) {
        errors.push(`${relPath}: application parity violation (${rule.msg})`);
      }
    }
    if (feNoBundledIdPrefixes.some((p) => relPath.startsWith(p)) && bundledAppIdRe.test(clean)) {
      errors.push(`${relPath}: application parity violation (hardcoded bundled app ID is forbidden in SDK/UI/Workbench/App Store)`);
    }
  }

  return errors;
}

export function checkFrontendTestParity({ packageJsonText, frontendTestFiles }) {
  const errors = [];
  if (!packageJsonText) return errors;
  let parsed;
  try {
    parsed = JSON.parse(packageJsonText);
  } catch (err) {
    errors.push(`package.json: invalid JSON (${err.message})`);
    return errors;
  }
  const testScript = typeof parsed?.scripts?.test === 'string' ? parsed.scripts.test : '';
  const referenced = new Set(
    testScript
      .split(/\s+/)
      .filter((tok) => tok.endsWith('.test.mjs')),
  );
  const actual = new Set(frontendTestFiles);
  for (const relPath of [...actual].sort()) {
    if (!referenced.has(relPath)) {
      errors.push(`package.json scripts.test is missing frontend test file '${relPath}'`);
    }
  }
  for (const relPath of [...referenced].sort()) {
    if (!actual.has(relPath)) {
      errors.push(`package.json scripts.test references non-existent frontend test file '${relPath}'`);
    }
  }
  return errors;
}

const ALLOWED_FRONTEND_LICENSES = new Set([
  '0BSD',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'BSL-1.0',
  'BlueOak-1.0.0',
  'CC-BY-4.0',
  'CC0-1.0',
  'ISC',
  'MIT',
  'MIT-0',
  'MPL-2.0',
  'Python-2.0',
  'Unlicense',
  'Zlib',
]);

function isAllowedFrontendSpdx(expr) {
  if (typeof expr !== 'string') return false;
  const trimmed = expr.trim().replace(/^\((.*)\)$/, '$1').trim();
  if (!trimmed) return false;
  // Disjunctive SPDX expression (`A OR B`): compliant if any alternative is allowed.
  const orBranches = trimmed.split(/\s+OR\s+/i);
  return orBranches.some((branch) => {
    const cleanBranch = branch.trim().replace(/^\((.*)\)$/, '$1').trim();
    const andTerms = cleanBranch.split(/\s+AND\s+/i).map((t) => t.trim().replace(/^\((.*)\)$/, '$1').trim());
    return andTerms.length > 0 && andTerms.every((term) => ALLOWED_FRONTEND_LICENSES.has(term));
  });
}

export function checkFrontendLicenseCompliance({ installedPackageLicenses }) {
  const errors = [];
  const reported = new Set();
  for (const { pkg, license } of installedPackageLicenses) {
    if (!isAllowedFrontendSpdx(license)) {
      const key = `${pkg}::${license}`;
      if (!reported.has(key)) {
        reported.add(key);
        errors.push(
          `frontend dependency '${pkg}' has disallowed license ${JSON.stringify(license)} (third-party deps must use permissive/dual-license-safe SPDX licenses matching deny.toml policy)`,
        );
      }
    }
  }
  return errors;
}

function collectInstalledFrontendLicenses(repoRoot) {
  const pnpmRoot = join(repoRoot, 'node_modules/.pnpm');
  if (!existsSync(pnpmRoot)) return [];
  const collected = [];
  for (const entry of readdirSync(pnpmRoot, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const nmDir = join(pnpmRoot, entry.name, 'node_modules');
    if (!existsSync(nmDir)) continue;
    for (const pkgEntry of readdirSync(nmDir, { withFileTypes: true })) {
      if (!pkgEntry.isDirectory()) continue;
      const pkgDirs = pkgEntry.name.startsWith('@')
        ? readdirSync(join(nmDir, pkgEntry.name), { withFileTypes: true })
            .filter((sub) => sub.isDirectory())
            .map((sub) => join(nmDir, pkgEntry.name, sub.name))
        : [join(nmDir, pkgEntry.name)];
      for (const dir of pkgDirs) {
        const pkgJsonPath = join(dir, 'package.json');
        if (!existsSync(pkgJsonPath)) continue;
        try {
          const parsed = JSON.parse(readFileSync(pkgJsonPath, 'utf8'));
          if (typeof parsed?.name !== 'string') continue;
          const version = typeof parsed.version === 'string' ? parsed.version : 'unknown';
          const license = typeof parsed.license === 'string'
            ? parsed.license
            : (typeof parsed.license?.type === 'string' ? parsed.license.type : '');
          collected.push({ pkg: `${parsed.name}@${version}`, license });
        } catch {
          // Ignore unreadable non-package metadata.
        }
      }
    }
  }
  return collected;
}

export function runAllStaticLintChecks(repoRoot = root) {
  const metadataJson = execFileSync('cargo', ['metadata', '--format-version=1', '--no-deps'], {
    cwd: repoRoot,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  });
  const metadata = JSON.parse(metadataJson);
  const wsIdSet = new Set(metadata.workspace_members);
  const wsPackages = metadata.packages.filter((p) => wsIdSet.has(p.id));

  const rootTomlText = readFileSync(join(repoRoot, 'Cargo.toml'), 'utf8');
  const memberManifests = wsPackages.map((p) => ({
    name: p.name,
    text: readFileSync(p.manifest_path, 'utf8'),
  }));

  const rustFiles = [];
  const rustIntegrationTestFiles = [];
  const crateLibs = [];
  for (const pkg of wsPackages) {
    const crateDir = pkg.manifest_path.replace(/\/Cargo\.toml$/, '');
    const srcDir = join(crateDir, 'src');
    const testsDir = join(crateDir, 'tests');
    const libPath = join(srcDir, 'lib.rs');
    if (existsSync(libPath)) {
      crateLibs.push({
        crateName: pkg.name,
        relPath: relative(repoRoot, libPath).replaceAll('\\', '/'),
        text: readFileSync(libPath, 'utf8'),
      });
    }
    for (const file of walkFiles(srcDir, (f) => f.endsWith('.rs'))) {
      rustFiles.push({
        crateName: pkg.name,
        relPath: relative(repoRoot, file).replaceAll('\\', '/'),
        text: readFileSync(file, 'utf8'),
      });
    }
    for (const file of walkFiles(testsDir, (f) => f.endsWith('.rs'))) {
      rustIntegrationTestFiles.push({
        crateName: pkg.name,
        relPath: relative(repoRoot, file).replaceAll('\\', '/'),
        text: readFileSync(file, 'utf8'),
      });
    }
  }

  const appsRoot = join(repoRoot, 'apps/builtin');
  const builtinEntries = readdirSync(appsRoot, { withFileTypes: true }).filter((d) =>
    d.isDirectory(),
  );
  const strayBuiltinDirErrors = builtinEntries
    .filter((d) => !existsSync(join(appsRoot, d.name, 'package.json')))
    .map(
      (d) =>
        `apps/builtin/${d.name}: non-app directory is forbidden in apps/builtin/ (missing package.json)`,
    );
  const appDirs = builtinEntries
    .filter((d) => existsSync(join(appsRoot, d.name, 'package.json')))
    .map((d) => d.name);
  const legacyManifestErrors = [...strayBuiltinDirErrors];
  const manifests = appDirs.map((dirName) => {
    const legacy = join(appsRoot, dirName, 'manifest.json');
    if (existsSync(legacy)) {
      legacyManifestErrors.push(`${relative(repoRoot, legacy).replaceAll('\\', '/')}: legacy manifest.json is forbidden; use unified package.json`);
    }
    const full = join(appsRoot, dirName, 'package.json');
    const text = readFileSync(full, 'utf8');
    let pkgId = dirName;
    try {
      const parsed = JSON.parse(text);
      if (typeof parsed?.name === 'string' && parsed.name.trim()) {
        pkgId = parsed.name.trim();
      }
    } catch {
      // Malformed JSON will be caught by schema validation below.
    }
    return {
      id: pkgId,
      dirName,
      relPath: relative(repoRoot, full).replaceAll('\\', '/'),
      text,
    };
  });

  const enArbText = readFileSync(join(repoRoot, 'apps/gui/lib/l10n/app_en.arb'), 'utf8');
  const zhArbText = readFileSync(join(repoRoot, 'apps/gui/lib/l10n/app_zh.arb'), 'utf8');
  const appLocales = manifests.map((m) => {
    const enPath = join(appsRoot, m.dirName, 'src/locales/en.ts');
    const zhPath = join(appsRoot, m.dirName, 'src/locales/zh.ts');
    return {
      appId: m.id,
      enText: existsSync(enPath) ? readFileSync(enPath, 'utf8') : null,
      zhText: existsSync(zhPath) ? readFileSync(zhPath, 'utf8') : null,
    };
  });

  const dartFiles = walkFiles(join(repoRoot, 'apps/gui/lib'), (f) => {
    if (!f.endsWith('.dart')) return false;
    const rel = relative(repoRoot, f).replaceAll('\\', '/');
    return !rel.startsWith('apps/gui/lib/l10n/') && !rel.startsWith('apps/gui/lib/src/rust/');
  }).map((f) => ({
    relPath: relative(repoRoot, f).replaceAll('\\', '/'),
    text: readFileSync(f, 'utf8'),
  }));

  const stageWebText = readFileSync(join(repoRoot, 'apps/gui/lib/src/compositor/compositor_stage_web.dart'), 'utf8');
  const stagePageText = readFileSync(join(repoRoot, 'apps/gui/lib/src/compositor/stage_page.dart'), 'utf8');

  const rustApiTexts = walkFiles(join(repoRoot, 'crates/gui-bridge/src/api'), (f) => f.endsWith('.rs'))
    .map((f) => readFileSync(f, 'utf8'));
  const frbGeneratedRustText = readFileSync(join(repoRoot, 'crates/gui-bridge/src/frb_generated.rs'), 'utf8');
  const frbDartApiTexts = walkFiles(join(repoRoot, 'apps/gui/lib/src/rust'), (f) => f.endsWith('.dart'))
    .map((f) => readFileSync(f, 'utf8'));
  const distRoot = join(repoRoot, 'crates/sys-apps/dist/apps');
  const distDirExists = existsSync(distRoot);
  const distAppIds = distDirExists
    ? readdirSync(distRoot, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name)
    : [];

  const miseTomlText = readFileSync(join(repoRoot, 'mise.toml'), 'utf8');
  const ciYmlPath = join(repoRoot, '.github/workflows/ci.yml');
  const ciYmlText = existsSync(ciYmlPath) ? readFileSync(ciYmlPath, 'utf8') : null;
  const forbiddenLegacyFiles = [
    'crates/space-os/src/runtime_services/personal.rs',
    'crates/space-os/src/runtime_services/wallpaper.rs',
    'apps/builtin/workbench/src/components/CompanionSlot.tsx',
    'apps/gui/lib/src/ui/screens/settings_screen.dart',
    'apps/gui/lib/src/ui/screens/modals/app_mount_modals.dart',
  ].filter((rel) => existsSync(join(repoRoot, rel)));

  const brandJsonPath = join(repoRoot, 'brand.json');
  const brandJsonText = existsSync(brandJsonPath) ? readFileSync(brandJsonPath, 'utf8') : null;
  const frontendFiles = [
    ...walkFiles(
      join(repoRoot, 'packages'),
      (p) => /\.(ts|tsx|js|mjs|css|json)$/.test(p) && !p.includes('/tests/'),
    ),
    ...walkFiles(
      join(repoRoot, 'apps/builtin'),
      (p) => /\.(ts|tsx|js|mjs|css|json)$/.test(p) && !p.includes('/tests/'),
    ),
  ].map((full) => ({
    relPath: relative(repoRoot, full).replaceAll('\\', '/'),
    text: readFileSync(full, 'utf8'),
  }));
  const packageJsonPath = join(repoRoot, 'package.json');
  const packageJsonText = existsSync(packageJsonPath) ? readFileSync(packageJsonPath, 'utf8') : null;
  const frontendTestFiles = [
    ...walkFiles(
      join(repoRoot, 'packages'),
      (p) => p.includes('/tests/') && p.endsWith('.test.mjs'),
    ),
    ...walkFiles(
      join(repoRoot, 'apps/builtin'),
      (p) => p.includes('/tests/') && p.endsWith('.test.mjs'),
    ),
  ].map((full) => relative(repoRoot, full).replaceAll('\\', '/'));
  const installedPackageLicenses = collectInstalledFrontendLicenses(repoRoot);

  const allErrors = [
    ...legacyManifestErrors,
    ...checkWorkspaceDag(wsPackages),
    ...checkCrateLintParity(rootTomlText, memberManifests),
    ...checkPanicFreeCrates(crateLibs),
    ...checkBoundedDecoderAllocations(rustFiles),
    ...checkNoEmptyErrDiscard(rustFiles),
    ...checkRustPurity(rustFiles),
    ...checkKaniAuthenticityAndParity(rustFiles, miseTomlText),
    ...checkWasmTestParity(rustFiles, rustIntegrationTestFiles, miseTomlText, ciYmlText),
    ...checkFrontendTestParity({ packageJsonText, frontendTestFiles }),
    ...checkFrontendLicenseCompliance({ installedPackageLicenses }),
    ...checkAuthzNoWildcardAllow(rustFiles),
    ...checkConstantTimeSecretCompareInCeremonies(rustFiles),
    ...checkNodeBootstrapThinness(rustFiles),
    ...checkSchemaVersion(manifests, rustFiles),
    ...checkI18nAndFlutterText({ enArbText, zhArbText, appLocales, dartFiles }),
    ...checkGuiLayerDag(dartFiles),
    ...checkCapabilityAndBoundaryInvariants({
      manifests,
      rustFiles,
      dartFiles,
      forbiddenExistingPaths: forbiddenLegacyFiles,
    }),
    ...checkWebSandbox(
      stageWebText,
      stagePageText,
      existsSync(join(repoRoot, 'apps/gui/web/_headers'))
        ? readFileSync(join(repoRoot, 'apps/gui/web/_headers'), 'utf8')
        : '',
    ),
    ...checkBrandDecoupling({ brandJsonText, rustFiles, dartFiles, frontendFiles }),
    ...checkApplicationParity({ rustFiles, dartFiles, frontendFiles }),
    ...checkGeneratedDrift({
      rustApiTexts,
      frbGeneratedRustText,
      frbDartApiTexts,
      distDirExists,
      appIds: manifests.map((m) => m.id),
      distAppIds,
    }),
  ];

  return {
    crateCount: wsPackages.length,
    rustFileCount: rustFiles.length,
    manifestCount: manifests.length,
    dartFileCount: dartFiles.length,
    errors: allErrors,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const result = runAllStaticLintChecks(root);
  if (result.errors.length > 0) {
    for (const err of result.errors) {
      console.error(`STATIC-LINT ERROR: ${err}`);
    }
    assert.fail(`Static architecture/domain lint failed with ${result.errors.length} error(s).`);
  }
  console.log(
    `static-lint: ok (${result.crateCount} crates, ${result.rustFileCount} Rust files, ${result.manifestCount} app manifests, ${result.dartFileCount} Dart files).`,
  );
}
