export interface FuzzyFieldMatch {
  score: number;
  indices: number[];
}

export interface FuzzyCandidateField {
  text: string;
  weight?: number;
}

export interface FuzzyMultiMatch {
  score: number;
  primaryIndices: number[];
}

export interface HighlightSegment {
  text: string;
  matched: boolean;
}

const BOUNDARY_SEPS = new Set([" ", "-", "_", ".", "/", "·"]);

function isBoundary(orig: string, idx: number): boolean {
  if (idx === 0) return true;
  const prev = orig[idx - 1];
  const curr = orig[idx];
  if (!prev || !curr) return false;
  if (BOUNDARY_SEPS.has(prev)) return true;
  return prev >= "a" && prev <= "z" && curr >= "A" && curr <= "Z";
}

function isSubsequence(needle: string, haystack: string): boolean {
  let i = 0;
  for (let j = 0; j < haystack.length && i < needle.length; j += 1) {
    if (haystack[j] === needle[i]) i += 1;
  }
  return i === needle.length;
}

function greedyMatchToken(
  tokenLower: string,
  candidate: string,
  candidateLower: string,
): FuzzyFieldMatch | null {
  const indices: number[] = [];
  let score = 0;
  let prevJ = -1;
  let i = 0;

  for (let j = 0; j < candidateLower.length && i < tokenLower.length; j += 1) {
    if (candidateLower[j] !== tokenLower[i]) continue;
    indices.push(j);
    score += 10;
    if (j === 0) score += 24;
    else if (isBoundary(candidate, j)) score += 18;
    if (prevJ === j - 1) score += 16;
    else if (prevJ >= 0) score -= Math.min(j - prevJ - 1, 10);
    prevJ = j;
    i += 1;
  }

  if (i !== tokenLower.length) return null;
  if (candidateLower === tokenLower) score += 500;
  score -= Math.min(candidateLower.length, 60) * 0.1;
  return { score, indices };
}

/**
 * Score an ordered subsequence match of `token` inside `candidate` with
 * word/CamelCase boundary and contiguity preference.
 */
export function fuzzyMatchToken(
  token: string,
  candidate: string,
): FuzzyFieldMatch | null {
  const tokenLower = token.toLowerCase();
  if (!tokenLower) return { score: 0, indices: [] };

  const candidateLower = candidate.toLowerCase();
  const m = tokenLower.length;
  const n = candidateLower.length;
  if (m > n || !isSubsequence(tokenLower, candidateLower)) return null;

  if (m > 64 || n > 256) {
    return greedyMatchToken(tokenLower, candidate, candidateLower);
  }

  const dp = new Float64Array(m * n).fill(-Infinity);
  const back = new Int32Array(m * n).fill(-1);

  for (let j = 0; j < n; j += 1) {
    if (candidateLower[j] !== tokenLower[0]) continue;
    const bonus = j === 0 ? 24 : isBoundary(candidate, j) ? 18 : 0;
    dp[j] = 10 + bonus;
  }

  for (let i = 1; i < m; i += 1) {
    const prevRow = (i - 1) * n;
    const curRow = i * n;
    let bestFarScore = -Infinity;
    let bestFarCol = -1;

    for (let j = i; j < n; j += 1) {
      const farCutoff = j - 11;
      const farScore = farCutoff >= i - 1 ? dp[prevRow + farCutoff] : undefined;
      if (farScore !== undefined && farScore > bestFarScore) {
        bestFarScore = farScore;
        bestFarCol = farCutoff;
      }

      if (candidateLower[j] !== tokenLower[i]) continue;
      const charGain = 10 + (isBoundary(candidate, j) ? 18 : 0);

      let bestScore = -Infinity;
      let bestPrev = -1;

      if (bestFarCol !== -1) {
        const score = bestFarScore + charGain - 10;
        if (score > bestScore) {
          bestScore = score;
          bestPrev = bestFarCol;
        }
      }

      const nearStart = Math.max(i - 1, j - 10);
      for (let k = nearStart; k < j; k += 1) {
        const prev = dp[prevRow + k];
        if (prev === undefined || prev === -Infinity) continue;
        const delta = k === j - 1 ? 16 : -(j - k - 1);
        const score = prev + charGain + delta;
        if (score > bestScore) {
          bestScore = score;
          bestPrev = k;
        }
      }

      if (bestPrev !== -1) {
        dp[curRow + j] = bestScore;
        back[curRow + j] = bestPrev;
      }
    }
  }

  const lastRow = (m - 1) * n;
  let endCol = -1;
  let bestEndScore = -Infinity;
  for (let j = m - 1; j < n; j += 1) {
    const val = dp[lastRow + j];
    if (val !== undefined && val > bestEndScore) {
      bestEndScore = val;
      endCol = j;
    }
  }
  if (endCol === -1) return null;

  const indices = Array.from<number>({ length: m }).fill(0);
  let col = endCol;
  for (let i = m - 1; i >= 0; i -= 1) {
    indices[i] = col;
    col = back[i * n + col] ?? -1;
  }

  let finalScore = bestEndScore;
  if (candidateLower === tokenLower) finalScore += 500;
  finalScore -= Math.min(n, 60) * 0.1;

  return { score: finalScore, indices };
}

/**
 * Match a whitespace-tokenized query across prioritized fields of one candidate.
 * Every token must match at least one field; highlights come from `fields[0]`.
 */
export function matchFuzzyFields(
  query: string,
  fields: FuzzyCandidateField[],
): FuzzyMultiMatch | null {
  const tokens = query.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) {
    return { score: 0, primaryIndices: [] };
  }

  let totalScore = 0;
  const primarySet = new Set<number>();

  for (const token of tokens) {
    let bestFieldScore = -Infinity;
    let bestIndices: number[] | null = null;
    let bestIsPrimary = false;

    for (let fIdx = 0; fIdx < fields.length; fIdx += 1) {
      const field = fields[fIdx];
      if (!field || !field.text) continue;
      const res = fuzzyMatchToken(token, field.text);
      if (!res) continue;
      const weighted = res.score + (field.weight ?? 0);
      if (weighted > bestFieldScore) {
        bestFieldScore = weighted;
        bestIndices = res.indices;
        bestIsPrimary = fIdx === 0;
      }
    }

    if (bestIndices === null) return null;
    totalScore += bestFieldScore;
    if (bestIsPrimary) {
      for (const idx of bestIndices) primarySet.add(idx);
    }
  }

  return {
    score: totalScore,
    primaryIndices: Array.from(primarySet).sort((a, b) => a - b),
  };
}

/**
 * Split `text` into contiguous matched / unmatched spans from character indices.
 */
export function buildHighlightSegments(
  text: string,
  indices: number[],
): HighlightSegment[] {
  if (indices.length === 0) {
    return text ? [{ text, matched: false }] : [];
  }
  const markSet = new Set(indices);
  const out: HighlightSegment[] = [];
  let curText = "";
  let curMatched = markSet.has(0);

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i] ?? "";
    const matched = markSet.has(i);
    if (matched === curMatched) {
      curText += ch;
    } else {
      if (curText) out.push({ text: curText, matched: curMatched });
      curText = ch;
      curMatched = matched;
    }
  }
  if (curText) out.push({ text: curText, matched: curMatched });
  return out;
}
