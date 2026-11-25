--------------------- MODULE BlobCompressionSafety ---------------------
EXTENDS Integers, FiniteSets

(***************************************************************************
 LayeredKernel Stage 1 Formal Model #6:
 Covers L0/L1 Blob DataChunk transparent compression security & policy rules
 (Assertion #17 + §3.1 / §3.2.3):
   - open_chunk 5-step fail-closed sequence:
       1. Header & binding check (object_id, domain_id, kind=DataChunk, encoded_length)
       2. XChaCha20-Poly1305 AEAD verification & decryption BEFORE zstd-sys
          (unauthenticated bytes NEVER reach the C decompressor!)
       3. compression == None => exact length == logical_length
       4. compression == Zstd => bounded single-frame (window_log <= 22),
          exact output == logical_length, zero trailing bytes (rejects Zip Bomb,
          truncated frame, oversized window, concatenated frames/trailing garbage);
          unknown compression tag (>= 2) => UnsupportedCompressionCodec fail-closed
       5. Keyed BLAKE3 ChunkFingerprint verification on decompressed plaintext
   - seal_chunk write path & dedup isolation:
       * BlobCompressionPolicy::Off MUST NEVER reuse a compressed historical chunk
         matching the same plaintext ChunkFingerprint (preserves side-channel isolation)
       * Presets Fast(L1) / Balanced(L3) / High(L9) all emit BlobCompressionV1::Zstd
         with window_log <= 22, zero level in ChunkDescriptor, 100% reader-interoperable
       * Minimum gain threshold (>= 12.5% savings) rejects negative expansion
***************************************************************************)

(*
  Read cases (modeled exhaustively):
    "ValidNone"       : AEAD ok, codec=0 (None), outLen=logicalLen, fp ok -> Accept
    "ValidZstdFast"   : AEAD ok, codec=1 (Zstd, written w/ Fast L1, wlog=18), exact len, no trailing, fp ok -> Accept
    "ValidZstdHigh"   : AEAD ok, codec=1 (Zstd, written w/ High L9, wlog=22), exact len, no trailing, fp ok -> Accept
    "BadAead"         : Forged ciphertext (AEAD fails), payload is malicious -> Reject BEFORE zstd!
    "ZipBomb"         : AEAD ok (malicious domain writer), codec=1, actualOut > logicalLen -> Reject
    "TruncatedFrame"  : AEAD ok, codec=1, actualOut < logicalLen -> Reject
    "WindowTooLarge"  : AEAD ok, codec=1, windowLog=23 (> 22) -> Reject
    "TrailingBytes"   : AEAD ok, codec=1, hasTrailing=TRUE -> Reject
    "UnknownCodec"    : AEAD ok, codec=2 (reserved/unknown) -> Reject (UnsupportedCompressionCodec)
    "BadFingerprint"  : AEAD ok, codec=1, decompress ok, plaintext fingerprint mismatch -> Reject

  Write cases:
    "WriteAutoComp"   : Auto(Balanced), compressible (>= 12.5% saved), dedup miss -> seals Zstd
    "WriteAutoIncomp" : Auto(Balanced), incompressible (< 12.5% saved) -> falls back None
    "WriteOffDedupHit": Policy=Off, domain dedup table HAS matching fingerprint stored as Zstd!
                        -> MUST NOT reuse compressed chunk; MUST seal fresh None!
    "WriteAutoDedup"  : Policy=Auto(Fast), domain dedup table HAS matching fingerprint stored as Zstd
                        -> safe to reuse existing Zstd chunk
*)
ReadCases == {
    "ValidNone", "ValidZstdFast", "ValidZstdHigh",
    "BadAead", "ZipBomb", "TruncatedFrame",
    "WindowTooLarge", "TrailingBytes", "UnknownCodec", "BadFingerprint"
}

WriteCases == {
    "WriteAutoComp", "WriteAutoIncomp", "WriteOffDedupHit", "WriteAutoDedup"
}

AeadOK(c) == c # "BadAead"
CodecOf(c) ==
    CASE c = "ValidNone" -> 0
      [] c = "UnknownCodec" -> 2
      [] OTHER -> 1
WindowLogOf(c) ==
    CASE c = "ValidZstdFast" -> 18
      [] c = "WindowTooLarge" -> 23
      [] OTHER -> 22
OutMatchesLogical(c) == c \notin {"ZipBomb", "TruncatedFrame"}
NoTrailing(c) == c # "TrailingBytes"
FpOK(c) == c # "BadFingerprint"

VARIABLES
    mode,               \* "Read" | "Write"
    rcase,              \* ReadCases
    wcase,              \* WriteCases
    step,               \* 0..5 for Read pipeline; 0..2 for Write pipeline
    aeadVerified,       \* BOOLEAN
    zstdCalled,         \* BOOLEAN
    readOutcome,        \* "Pending" | "Accepted" | "RejectedAead" | "RejectedZipBombOrLen" | "RejectedWindow" | "RejectedTrailing" | "UnsupportedCodec" | "RejectedFingerprint"
    writeCodec,         \* -1..1 (-1 pending, 0 None, 1 Zstd)
    writeReusedDedup,   \* BOOLEAN
    writeDone           \* BOOLEAN

vars == <<mode, rcase, wcase, step, aeadVerified, zstdCalled, readOutcome,
          writeCodec, writeReusedDedup, writeDone>>

Init ==
    \/ /\ mode = "Read"
       /\ rcase \in ReadCases
       /\ wcase = "WriteAutoComp"
       /\ step = 0
       /\ aeadVerified = FALSE
       /\ zstdCalled = FALSE
       /\ readOutcome = "Pending"
       /\ writeCodec = -1
       /\ writeReusedDedup = FALSE
       /\ writeDone = FALSE
    \/ /\ mode = "Write"
       /\ rcase = "ValidNone"
       /\ wcase \in WriteCases
       /\ step = 0
       /\ aeadVerified = FALSE
       /\ zstdCalled = FALSE
       /\ readOutcome = "Pending"
       /\ writeCodec = -1
       /\ writeReusedDedup = FALSE
       /\ writeDone = FALSE

(* ==================== READ PIPELINE (5-STEP FAIL-CLOSED) ==================== *)

(* Step 1 -> 2: Header/binding check + AEAD verify & decrypt BEFORE zstd *)
ReadStepAead ==
    /\ mode = "Read"
    /\ step = 0
    /\ readOutcome = "Pending"
    /\ IF AeadOK(rcase) THEN
          /\ aeadVerified' = TRUE
          /\ step' = 1
          /\ UNCHANGED readOutcome
       ELSE
          /\ aeadVerified' = FALSE
          /\ step' = 5
          /\ readOutcome' = "RejectedAead"
    /\ UNCHANGED <<mode, rcase, wcase, zstdCalled, writeCodec, writeReusedDedup, writeDone>>

(* Step 3/4: Dispatch codec ONLY after AEAD verified *)
ReadStepDecode ==
    /\ mode = "Read"
    /\ step = 1
    /\ aeadVerified
    /\ readOutcome = "Pending"
    /\ IF CodecOf(rcase) = 0 THEN
          /\ IF OutMatchesLogical(rcase) THEN
                /\ step' = 2
                /\ UNCHANGED readOutcome
             ELSE
                /\ step' = 5
                /\ readOutcome' = "RejectedZipBombOrLen"
          /\ UNCHANGED zstdCalled
       ELSE IF CodecOf(rcase) = 1 THEN
          /\ zstdCalled' = TRUE
          /\ IF WindowLogOf(rcase) > 22 THEN
                /\ step' = 5
                /\ readOutcome' = "RejectedWindow"
             ELSE IF ~OutMatchesLogical(rcase) THEN
                /\ step' = 5
                /\ readOutcome' = "RejectedZipBombOrLen"
             ELSE IF ~NoTrailing(rcase) THEN
                /\ step' = 5
                /\ readOutcome' = "RejectedTrailing"
             ELSE
                /\ step' = 2
                /\ UNCHANGED readOutcome
       ELSE
          \* Unknown codec tag (>= 2) -> fail-closed UnsupportedCompressionCodec WITHOUT calling zstd
          /\ step' = 5
          /\ readOutcome' = "UnsupportedCodec"
          /\ UNCHANGED zstdCalled
    /\ UNCHANGED <<mode, rcase, wcase, aeadVerified, writeCodec, writeReusedDedup, writeDone>>

(* Step 5: Verify keyed BLAKE3 ChunkFingerprint over decompressed plaintext *)
ReadStepFingerprint ==
    /\ mode = "Read"
    /\ step = 2
    /\ readOutcome = "Pending"
    /\ step' = 5
    /\ readOutcome' = IF FpOK(rcase) THEN "Accepted" ELSE "RejectedFingerprint"
    /\ UNCHANGED <<mode, rcase, wcase, aeadVerified, zstdCalled, writeCodec, writeReusedDedup, writeDone>>

(* ==================== WRITE PIPELINE & OFF DEDUP ISOLATION ==================== *)

WriteStepSeal ==
    /\ mode = "Write"
    /\ ~writeDone
    /\ writeDone' = TRUE
    /\ step' = 2
    /\ CASE wcase = "WriteAutoComp" ->
              /\ writeCodec' = 1
              /\ writeReusedDedup' = FALSE
         [] wcase = "WriteAutoIncomp" ->
              /\ writeCodec' = 0
              /\ writeReusedDedup' = FALSE
         [] wcase = "WriteOffDedupHit" ->
              \* Security rule: Policy=Off MUST IGNORE compressed dedup hit and seal fresh None!
              /\ writeCodec' = 0
              /\ writeReusedDedup' = FALSE
         [] wcase = "WriteAutoDedup" ->
              /\ writeCodec' = 1
              /\ writeReusedDedup' = TRUE
    /\ UNCHANGED <<mode, rcase, wcase, aeadVerified, zstdCalled, readOutcome>>

Next ==
    \/ ReadStepAead
    \/ ReadStepDecode
    \/ ReadStepFingerprint
    \/ WriteStepSeal

Fairness ==
    /\ WF_vars(ReadStepAead)
    /\ WF_vars(ReadStepDecode)
    /\ WF_vars(ReadStepFingerprint)
    /\ WF_vars(WriteStepSeal)

Spec == Init /\ [][Next]_vars /\ Fairness

(* ==================== SAFETY INVARIANTS ==================== *)

TypeOK ==
    /\ mode \in {"Read", "Write"}
    /\ rcase \in ReadCases
    /\ wcase \in WriteCases
    /\ step \in 0..5

(* CRITICAL SECURITY INVARIANT: Unauthenticated ciphertext NEVER reaches zstd-sys *)
AeadStrictlyBeforeZstd ==
    zstdCalled => aeadVerified

(* All adversarial read inputs fail closed; ONLY genuinely valid chunks are Accepted *)
ReadOnlyAcceptsValidChunks ==
    (mode = "Read" /\ readOutcome = "Accepted") =>
        rcase \in {"ValidNone", "ValidZstdFast", "ValidZstdHigh"}

(* Unknown codec tag fail-closed with explicit UnsupportedCodec and NEVER invokes zstd *)
UnknownCodecFailClosed ==
    (mode = "Read" /\ rcase = "UnknownCodec") =>
        (~zstdCalled /\ (step = 5 => readOutcome = "UnsupportedCodec"))

(* ZipBomb, Truncated, WindowTooLarge, TrailingBytes, BadAead, BadFingerprint NEVER accepted *)
AdversarialInputsRejected ==
    (mode = "Read" /\ step = 5 /\ rcase \notin {"ValidNone", "ValidZstdFast", "ValidZstdHigh"}) =>
        (readOutcome # "Accepted" /\ readOutcome # "Pending")

(* CRITICAL DEDUP ISOLATION: Policy=Off NEVER reuses compressed chunk and ALWAYS seals None *)
OffPolicyNeverReusesCompressedChunk ==
    (mode = "Write" /\ wcase = "WriteOffDedupHit" /\ writeDone) =>
        (~writeReusedDedup /\ writeCodec = 0)

(* Incompressible data falls back to None (zero negative expansion) *)
IncompressibleFallsBackToNone ==
    (mode = "Write" /\ wcase = "WriteAutoIncomp" /\ writeDone) =>
        (writeCodec = 0)

(* ==================== LIVENESS ==================== *)

(* Both valid presets (Fast L1 & High L9) and None are always accepted by the same reader *)
ValidChunksEventuallyAccepted ==
    (mode = "Read" /\ rcase \in {"ValidNone", "ValidZstdFast", "ValidZstdHigh"}) =>
        <>(readOutcome = "Accepted")

AllPipelinesTerminate ==
    <>( (mode = "Read" /\ step = 5) \/ (mode = "Write" /\ writeDone) )

=============================================================================
