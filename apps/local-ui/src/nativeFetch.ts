type NativeApi = {
  apiOrigin?: () => string;
  apiToken?: () => string;
};

export function nativeFetch(path: string, options?: RequestInit): Promise<Response> {
  const bridge = (window as Window & { CryptoPigeonFiles?: NativeApi }).CryptoPigeonFiles;
  if (options?.method !== "POST" || !path.startsWith("/api/") || !bridge?.apiOrigin || !bridge.apiToken) {
    return fetch(path, options);
  }
  const headers = new Headers(options.headers);
  headers.set("X-Pigeon-Local-Token", bridge.apiToken());
  return fetch(bridge.apiOrigin() + path, { ...options, headers, credentials: "omit", redirect: "error" });
}
