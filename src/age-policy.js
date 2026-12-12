// Issuer-side only. The caller supplies its clock and a date from its own
// authenticated synthetic subject record, never a request body or a shop ID.
const referenceCalendar = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Europe/Amsterdam", calendar: "gregory", numberingSystem: "latn",
  year: "numeric", month: "2-digit", day: "2-digit",
});

export function eligibleForSyntheticAge18(birthDate, now) {
  if (typeof birthDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(birthDate)
      || !(now instanceof Date) || !Number.isFinite(now.getTime())) return false;
  const parsed = new Date(birthDate + "T00:00:00.000Z");
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== birthDate
      || birthDate.startsWith("0000")) return false;
  const parts = Object.fromEntries(referenceCalendar.formatToParts(now).map(p => [p.type, p.value]));
  const years = Number(parts.year) - Number(birthDate.slice(0, 4));
  // A synthetic February 29 birthday qualifies on March 1 in a non-leap year.
  return years > 18 || (years === 18 && parts.month + "-" + parts.day >= birthDate.slice(5));
}
