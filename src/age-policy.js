// The issuer's calendar defines age, including on the day of the 18th birthday.
const referenceCalendar = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Europe/Amsterdam", calendar: "gregory", numberingSystem: "latn",
  year: "numeric", month: "2-digit", day: "2-digit",
});

export function syntheticAge(birthDate, now) {
  if (typeof birthDate !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(birthDate)
      || !(now instanceof Date) || !Number.isFinite(now.getTime())) return null;
  const parsed = new Date(birthDate + "T00:00:00.000Z");
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString().slice(0, 10) !== birthDate
      || birthDate.startsWith("0000")) return null;
  const parts = Object.fromEntries(referenceCalendar.formatToParts(now).map(p => [p.type, p.value]));
  const years = Number(parts.year) - Number(birthDate.slice(0, 4));
  // A synthetic February 29 birthday qualifies on March 1 in a non-leap year.
  return years - Number(parts.month + "-" + parts.day < birthDate.slice(5));
}

export function eligibleForSyntheticAge18(birthDate, now) {
  return syntheticAge(birthDate, now) >= 18;
}

export function subjectAge(person, now) {
  return person.declared_demo_age ?? syntheticAge(person.birthday, now);
}
