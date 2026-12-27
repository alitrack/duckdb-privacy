-- duckdb-privacy smoke tests — run with: duckdb -unsigned
--   LOAD 'privacy.duckdb_extension'; .read test/smoke.sql
-- Every assertion uses the extension's own output; deterministic ops are
-- cross-checked against the Lua reference (libs/privacy/privacy.lua) with
-- fixed seeds, so a regression shows up as a value mismatch.
--
-- Naming: `mask` = Lua-compatible mode-based starring; `mask(v, kind)` = PII
-- kind masking (phone/email/name/id/...); `mask_cn` follows GB/T 37964 rules.

LOAD 'privacy.duckdb_extension';

-- ── DP: structural invariants (PRNG stream position is not pinned) ──
SELECT dp_count(1000, 0.01) IS NOT NULL AS dp_count_runs;

-- Materialize volatile expressions once. Rounded noise may coincide, but
-- a whole repeated vector or folded JSON expression must fail the test.
WITH draws AS MATERIALIZED (
  SELECT i, laplace(1.0) AS l, dp_count(100) AS c, dp_sum(100.0, 1.0) AS s,
         privacy('{"op":"laplace","scale":1}') AS j, laplace(1.0, 42) AS fixed
  FROM range(5000) t(i)
)
SELECT CASE WHEN count(*) = 2952
    AND count(*) FILTER (WHERE a.l <> b.l) > 2000
    AND count(*) FILTER (WHERE a.c <> b.c) > 1000
    AND count(*) FILTER (WHERE a.s <> b.s) > 2000
    AND count(*) FILTER (WHERE a.j <> b.j) > 2000
    AND count(DISTINCT a.fixed) = 1
  THEN true ELSE error('repeated noise or unstable explicit seed') END AS fresh_chunks
FROM draws a JOIN draws b ON b.i = a.i + 2048;

-- laplace b=2: symmetric distribution over many draws.
-- The 2nd argument is a seed, so it must vary per row — a constant seed makes
-- every row return the identical value and the symmetry check is meaningless.
CREATE TEMP TABLE t AS SELECT laplace(2, i::DOUBLE) AS x FROM range(10000) AS r(i);
SELECT
  (SELECT count(*) FROM t WHERE CAST(x AS DOUBLE) > 0)::DOUBLE / 10000.0
    BETWEEN 0.45 AND 0.55 AS lap_symmetric;
DROP TABLE t;

-- ── DP session ledger: allocations accumulate, overspend is flagged ──
SELECT dp_alloc('t1', 'a', 0.5, 0.5) IS NOT NULL AS alloc_a;
SELECT dp_alloc('t1', 'b', 0.6, 0.5) IS NOT NULL AS alloc_b;
-- 0.5 + 0.6 = 1.1 > 0.5 budget: still recorded (audit), flagged over_budget
SELECT (dp_budget('t1') ->> 'total')::DOUBLE > 1.0 AS budget_overspent;
SELECT (dp_budget('t1') ->> 'entries')::INT = 2 AS ledger_entries;
-- dp_compose natural call shape (no "op" field): previously the named function
-- reused the dispatcher, which defaulted to "mask" and returned empty. It now
-- calls dp_compose directly, so the epsilon field is honoured.
SELECT dp_compose('{"epsilon":0.5}') LIKE '%basic_total%' AS dp_compose_natural;
-- Re-review P3-2: an out-of-domain epsilon (e.exp() overflow) or delta outside
-- (0,1) (ln(1/delta) diverges / sqrt of a negative) used to emit inf/NaN
-- tokens that are not valid JSON. They must now be a structured error.
SELECT dp_compose('{"epsilon":1000}') LIKE '%error%' AS dp_compose_huge_eps_err;
SELECT dp_compose('{"epsilon":0.5,"delta":0}') LIKE '%error%' AS dp_compose_delta0_err;
-- Re-review P1-4: a 10-byte count/n field (1e19) used to saturate to i64::MAX
-- and trigger a capacity-overflow abort. Capped -> structured error.
SELECT dp_compose('{"epsilon":0.5,"count":1e19}') LIKE '%error%' AS dp_compose_count_capped;
SELECT privacy('{"op":"dp_alloc","n":1e19,"budget":1}') LIKE '%error%' AS dp_alloc_n_capped;

-- ── mask: mode-based (Lua-compatible) ──
SELECT mask('13812345678') = '1*********8' AS mask_star_default;

-- ── mask(value, kind): PII kind rules ──
SELECT mask('13812345678', 'phone') = '138****5678' AS mask_phone;
SELECT mask('abc@example.com', 'email') = 'a**@example.com' AS mask_email;
SELECT mask('张三丰', 'name') = '张*丰' AS mask_name;
SELECT mask('110101199003078515', 'id') = '110101********8515' AS mask_id;
SELECT mask(NULL, 'phone') IS NULL AS mask_null;

-- ── CN rules (GB/T 37964) ──
SELECT mask_cn('13812345678', 'phone') = '138****5678' AS cn_phone;
SELECT mask_cn('张三', 'name') = '张*' AS cn_name_2char;
SELECT mask_cn('张三丰', 'name') = '张**' AS cn_name_3char;
SELECT mask_cn('110101199003078515', 'idcard') = '110101********8515' AS cn_id;
SELECT mask_cn('13812345678', 'mobile', 'star') = '138****5678' AS cn_3arg;

-- ── date shift (MIMIC-style, deterministic) ──
SELECT dateshift('2020-05-15') IS NOT NULL AS dateshift_runs;
SELECT dateshift('2020-05-15') = dateshift('2020-05-15') AS dateshift_deterministic;
SELECT dateshift('2020-01-01') < dateshift('2020-06-01') AS dateshift_order;
-- dateoffset(date, delta) undoes a shift: date - delta
CREATE TEMP TABLE td AS SELECT dateshift('2020-05-15') AS s, '2020-05-15' AS orig;
SELECT dateoffset(s::DATE, s::DATE - orig::DATE) = orig AS dateoffset_roundtrip FROM td;
DROP TABLE td;

-- Chinese dates (YYYY年MM月DD日): the 'cn' branch was dead code, so before the
-- fix dateshift('2020-05-01') returned 'null' and the date passed through
-- unmasked. Now it auto-detects the separator, shifts, and keeps the 年月日 form.
SELECT dateshift('2020年05月01日') LIKE '%年%月%日%' AS dateshift_cn_format;
SELECT dateshift('2020年05月01日') IS NOT NULL AND dateshift('2020年05月01日') <> 'null'
  AS dateshift_cn_not_null;

-- ── redact_text: PHI types, including separator-bearing identifiers ──
SELECT redact_text('Call John at 555-123-4567 for the admission at St Mary''s Hospital')
  LIKE '%[**PHONE**]%' AS redact_phone;
SELECT redact_text('Patient born 1985-03-12, MRN: A-12345')
  LIKE '%[**DATE**]%' AS redact_dob;
SELECT redact_text('The SSN is 123-45-6789') LIKE '%[**SSN**]%' AS redact_ssn;

-- ── redact_text: CJK characters directly adjacent to a number (no space).
-- Regression: a single-byte boundary slice put the cut mid-character here and
-- panicked -> SIGABRT the whole DuckDB process. Must redact, not crash. ──
SELECT redact_text('手机号13812345678谢谢') LIKE '%[**PHONE**]%' AS redact_cjk_phone;
SELECT redact_text('联系电话13912345678') LIKE '%[**PHONE**]%' AS redact_cjk_phone_right;

-- ── FPE: key is mandatory (an all-zero key would be no encryption) ──
SELECT fpe_encode('1234567890123456', 'key12345678901', '00000000000000')
  LIKE '%key%' AS fpe_rejects_bad_key;
-- Re-review P1-1: a non-ASCII custom alphabet made `base`/`n` use byte length
-- (more than the char count), so the FF3 encode loop indexed alpha_chars past
-- the end and panicked -> SIGABRT. It must not crash: a tiny radix^n is
-- rejected as a structured error, a large one round-trips.
SELECT privacy('{"op":"fpe_encode","v":"你好你好","key":"0123456789abcdef0123456789abcdef","alphabet":"你好"}')
  LIKE '%error%' AS fpe_nonascii_tiny_err;
SELECT (privacy('{"op":"fpe_decode","v":"六二九二十九十八四五","key":"0123456789abcdef0123456789abcdef","tweak":"00000000000000","alphabet":"一二三四五六七八九十"}')
  ->> 'value') = '一二三四五六七八九十' AS fpe_nonascii_roundtrip;
-- Re-review P1-2: mask_cn byte-offset slicing on a non-ASCII value of the same
-- byte length put a cut mid-character and panicked -> SIGABRT. It must mask
-- (fall back to generic starring), not crash.
SELECT mask_cn('🀀🀀🀀🀀é', 'idcard') IS NOT NULL AS mask_cn_nonascii_idcard;
SELECT mask_cn('🀀🀀你', 'mobile') IS NOT NULL AS mask_cn_nonascii_mobile;
-- Re-review P1-3: a caller head/tail of 1e300 saturated `as usize` to
-- usize::MAX, which broke the guard and OOB'd the slice -> SIGABRT. The star
-- modes must clamp, not crash.
SELECT privacy('{"op":"mask","mode":"star","v":"abc","head":1e300,"tail":1}') IS NOT NULL AS star_head_tail_capped;
SELECT privacy('{"op":"mask_kind","v":"abc","head":1e300,"tail":1}') IS NOT NULL AS mask_kind_head_tail_capped;
-- Re-review P1-5: an ordered kanon_report whose sensitive values parse to NaN
-- made emd_1d's partial_cmp().unwrap() panic -> SIGABRT. Non-finite values are
-- now rejected (the report still returns, as a structured value).
SELECT privacy('{"op":"kanon_report","ordered":true,"k":2,"records":[{"id":1,"qi":{"age":1},"sens":"NaN"},{"id":2,"qi":{"age":2},"sens":"NaN"},{"id":3,"qi":{"age":3},"sens":"1"}]}')
  IS NOT NULL AS kanon_report_nan_sens;

CREATE TEMP TABLE fpe AS SELECT
  fpe_encode('1234567890123456', '0123456789abcdef0123456789abcdef', '00000000000000') AS enc;
SELECT
  length((SELECT enc FROM fpe)) = length('1234567890123456') AS fpe_len_preserved,
  (SELECT enc FROM fpe) <> '1234567890123456' AS fpe_changed,
  fpe_decode((SELECT enc FROM fpe), '0123456789abcdef0123456789abcdef', '00000000000000')
    = '1234567890123456' AS fpe_roundtrip;
DROP TABLE fpe;

-- deterministic per (key, tweak); a different tweak changes the ciphertext
SELECT fpe_encode('1234567890123456', '0123456789abcdef0123456789abcdef', '00000000000000')
     = fpe_encode('1234567890123456', '0123456789abcdef0123456789abcdef', '00000000000000')
  AS fpe_deterministic;
SELECT fpe_encode('1234567890123456', '0123456789abcdef0123456789abcdef', '00000000000000')
    <> fpe_encode('1234567890123456', '0123456789abcdef0123456789abcdef', '00000000000001')
  AS fpe_tweak_sensitive;

-- ── dispatcher: unknown op / bad JSON are NULL, not empty string ──
SELECT privacy('{"op":"nonexistent","x":1}') IS NULL AS unknown_op_is_null;
SELECT privacy('not json') IS NULL AS bad_json_is_null;
-- Truncated escape: a JSON string that ends on a backslash / has a short \u
-- used to index past the buffer (-> SIGABRT). Must be NULL, not a crash.
SELECT privacy('{"v":"abc\') IS NULL AS truncated_escape_is_null;
-- Re-review P1: an unterminated object with a trailing comma (or a lone '{')
-- reached parse_string's entry at *pos == len() and indexed past the buffer
-- (-> SIGABRT). Must be NULL, not a crash.
SELECT privacy('{"v":"x",') IS NULL AS trailing_comma_object_is_null;
SELECT privacy('{') IS NULL AS lone_brace_is_null;
SELECT privacy('{"op":"mask","v":"13812345678","kind":"phone"}') = '138****5678'
  AS dispatcher_respects_kind;

-- ── k-anonymity via the dispatcher (records form) ──
SELECT privacy('{"op":"kanon","records":[{"id":1,"qi":{"age":25,"city":"hz"}},{"id":2,"qi":{"age":26,"city":"hz"}},{"id":3,"qi":{"age":60,"city":"sh"}},{"id":4,"qi":{"age":61,"city":"sh"}}],"k":2}')
  LIKE '%groups%' AS kanon_runs;

SELECT 'ALL SMOKE TESTS DONE' AS done;
