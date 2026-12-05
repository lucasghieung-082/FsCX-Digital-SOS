export function getEnv(name: string): string | undefined {
  const value = process.env[name];
  return value && value.trim() ? value.trim() : undefined;
}

export function hasEnv(name: string): boolean {
  return Boolean(getEnv(name));
}
