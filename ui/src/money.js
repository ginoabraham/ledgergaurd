// Format integer cents as dollars without floating point arithmetic.
export function formatCents(cents) {
  if (cents === null || cents === undefined || cents === "") return "";
  const value = BigInt(cents);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const whole = abs / 100n;
  const frac = (abs % 100n).toString().padStart(2, "0");
  return `${negative ? "-" : ""}$${whole.toLocaleString("en-US")}.${frac}`;
}

// Parse a dollar string such as "2300.00" or "2,300" into integer cents. Returns null when invalid.
export function parseDollars(input) {
  const cleaned = String(input).replace(/[$,\s]/g, "");
  if (!/^\d+(\.\d{1,2})?$/.test(cleaned)) return null;
  const [whole, frac = ""] = cleaned.split(".");
  return Number(BigInt(whole) * 100n + BigInt(frac.padEnd(2, "0")));
}
