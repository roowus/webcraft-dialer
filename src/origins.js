/// Exact-match origin parsing for the allowlists: "https://a.example,
/// https://b.example" into a Set.
export function parseOrigins(value) {
  return new Set(
    (value ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );
}
