export const RISK_REASONS = Object.freeze({
  SETUID: 'setuid',
  SETGID: 'setgid',
  WORLD_WRITABLE: 'world_writable',
});

export function classifyMode(mode) {
  const numericMode = Number(mode ?? 0);
  const reasons = [];
  if (numericMode & 0o4000) reasons.push(RISK_REASONS.SETUID);
  if (numericMode & 0o2000) reasons.push(RISK_REASONS.SETGID);
  if (numericMode & 0o0002) reasons.push(RISK_REASONS.WORLD_WRITABLE);
  return { risky: reasons.length > 0, reasons };
}

export function classifyStats(stats) {
  return classifyMode(stats?.mode);
}

export function formatMode(mode) {
  return `0o${(Number(mode ?? 0) & 0o7777).toString(8).padStart(4, '0')}`;
}

export function isRiskyMode(mode) {
  return classifyMode(mode).risky;
}
