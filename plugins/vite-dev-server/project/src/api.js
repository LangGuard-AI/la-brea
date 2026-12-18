// Thin wrapper around the payments API. In dev the Vite proxy adds the API key
// (vite.config.js), so nothing secret lives in the browser bundle.
const BASE = '/api/v1'

async function get(path, params = {}) {
  const qs = new URLSearchParams(params).toString()
  const res = await fetch(`${BASE}${path}${qs ? `?${qs}` : ''}`, {
    headers: { Accept: 'application/json' },
  })
  if (!res.ok) {
    throw new Error(`${res.status} ${res.statusText}`)
  }
  return res.json()
}

export const getSummary = (merchantId) => get(`/merchants/${merchantId}/summary`)
export const getTransfers = (merchantId, page = 1) =>
  get(`/merchants/${merchantId}/transfers`, { page, per_page: 25 })
export const getPayouts = (merchantId) => get(`/merchants/${merchantId}/payouts`)
