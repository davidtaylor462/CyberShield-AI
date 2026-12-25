const KEY = 'apiToken'

export const getToken = () => sessionStorage.getItem(KEY)
export const setToken = (token: string) => sessionStorage.setItem(KEY, token)
export const clearToken = () => sessionStorage.removeItem(KEY)

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`/api${path}`, {
    ...init,
    headers: { ...init.headers, Authorization: `Bearer ${getToken() ?? ''}` },
  })
  if (response.status === 401) {
    clearToken()
    window.dispatchEvent(new Event('signed-out'))
  }
  const body = await response.json().catch(() => null)
  if (!response.ok)
    throw new ApiError(response.status, body?.error?.message ?? `request failed (${response.status})`)
  return body as T
}
