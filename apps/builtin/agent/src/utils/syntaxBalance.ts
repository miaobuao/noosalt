const REGEX_PRECEDING_KEYWORDS = new Set([
  "return",
  "case",
  "throw",
  "typeof",
  "void",
  "delete",
  "in",
  "of",
  "instanceof",
  "await",
  "yield",
  "new",
  "else",
  "do",
]);

const CONTROL_PAREN_KEYWORDS = new Set(["if", "while", "for", "with"]);

function readPrecedingIdentifier(code: string, indexBefore: number): string | null {
  let j = indexBefore;
  while (j >= 0 && /\s/.test(code[j]!)) j -= 1;
  if (j < 0 || !/[A-Za-z0-9_$]/.test(code[j]!)) return null;
  let start = j;
  while (start > 0 && /[A-Za-z0-9_$]/.test(code[start - 1]!)) start -= 1;
  return code.slice(start, j + 1);
}

function canStartRegex(
  code: string,
  slashIndex: number,
  lastClosedControlParenIndex: number,
): boolean {
  let j = slashIndex - 1;
  while (j >= 0 && /\s/.test(code[j]!)) j -= 1;
  if (j < 0) return true;
  if (j === lastClosedControlParenIndex) return true;
  const prev = code[j]!;
  if ("([{,;:=!?&|~+-*%^<>".includes(prev)) return true;
  if (/[A-Za-z0-9_$]/.test(prev)) {
    const word = readPrecedingIdentifier(code, j);
    return word !== null && REGEX_PRECEDING_KEYWORDS.has(word);
  }
  return false;
}

function isJsLineTerminator(ch: string): boolean {
  return ch === "\n" || ch === "\r" || ch === "\u2028" || ch === "\u2029";
}

/**
 * Lexical delimiter balance guard ensuring user source cannot prematurely close
 * an async function / IIFE wrapper inside a sandbox Worker script.
 */
export function validateJsSyntaxBalance(code: string): void {
  const stack: string[] = [];
  const parenIsControl: boolean[] = [];
  let lastClosedControlParenIndex = -1;
  let i = 0;
  const n = code.length;
  let state: "code" | "sq" | "dq" | "tpl" | "line" | "block" | "regex" | "regexClass" = "code";
  const tplBraceDepths: number[] = [];

  while (i < n) {
    const ch = code[i]!;
    const next = code[i + 1] ?? "";

    if (state === "line") {
      if (isJsLineTerminator(ch)) state = "code";
      i += 1;
      continue;
    }
    if (state === "block") {
      if (ch === "*" && next === "/") {
        state = "code";
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }
    if (state === "sq") {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === "'") state = "code";
      i += 1;
      continue;
    }
    if (state === "dq") {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === '"') state = "code";
      i += 1;
      continue;
    }
    if (state === "regex") {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === "[") {
        state = "regexClass";
        i += 1;
        continue;
      }
      if (ch === "/" || isJsLineTerminator(ch)) state = "code";
      i += 1;
      continue;
    }
    if (state === "regexClass") {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === "]") state = "regex";
      else if (isJsLineTerminator(ch)) state = "code";
      i += 1;
      continue;
    }
    if (state === "tpl") {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === "`") {
        state = "code";
        i += 1;
        continue;
      }
      if (ch === "$" && next === "{") {
        tplBraceDepths.push(stack.length);
        stack.push("{");
        state = "code";
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }

    // Normal code state
    // Reject Annex B HTML-like comments (`<!--` / `-->`) which cause parser differentials
    // between classic scripts and strict lexical scanners.
    if (
      (ch === "<" && code.startsWith("<!--", i)) ||
      (ch === "-" && code.startsWith("-->", i))
    ) {
      throw new SyntaxError("HTML-like comments are not allowed in sandboxed scripts");
    }
    if (ch === "/" && next === "/") {
      state = "line";
      i += 2;
      continue;
    }
    if (ch === "/" && next === "*") {
      state = "block";
      i += 2;
      continue;
    }
    if (ch === "/" && canStartRegex(code, i, lastClosedControlParenIndex)) {
      state = "regex";
      i += 1;
      continue;
    }
    if (ch === "'") {
      state = "sq";
      i += 1;
      continue;
    }
    if (ch === '"') {
      state = "dq";
      i += 1;
      continue;
    }
    if (ch === "`") {
      state = "tpl";
      i += 1;
      continue;
    }
    if (ch === "{" || ch === "(" || ch === "[") {
      if (ch === "(") {
        const kw = readPrecedingIdentifier(code, i - 1);
        parenIsControl.push(kw !== null && CONTROL_PAREN_KEYWORDS.has(kw));
      }
      stack.push(ch);
      i += 1;
      continue;
    }
    if (ch === "}" || ch === ")" || ch === "]") {
      const expected = ch === "}" ? "{" : ch === ")" ? "(" : "[";
      const top = stack.pop();
      if (top !== expected) {
        throw new SyntaxError(`Unexpected '${ch}' in codemode script`);
      }
      if (ch === ")") {
        const wasControl = parenIsControl.pop() ?? false;
        if (wasControl) lastClosedControlParenIndex = i;
      }
      if (
        ch === "}" &&
        tplBraceDepths.length > 0 &&
        tplBraceDepths[tplBraceDepths.length - 1] === stack.length
      ) {
        tplBraceDepths.pop();
        state = "tpl";
      }
      i += 1;
      continue;
    }
    i += 1;
  }

  if (state === "sq" || state === "dq" || state === "tpl") {
    throw new SyntaxError("Unterminated string or template literal in codemode script");
  }
  if (state === "block") {
    throw new SyntaxError("Unterminated block comment in codemode script");
  }
  if (stack.length > 0) {
    throw new SyntaxError(`Unclosed '${stack[stack.length - 1]}' in codemode script`);
  }
}
