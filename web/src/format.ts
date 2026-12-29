export const words = (s: string) => s.replace(/[_.]/g, ' ')

export function sentence(s: string): string {
  const t = words(s)
  return t.charAt(0).toUpperCase() + t.slice(1)
}

export function when(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime())
    ? 'unknown date'
    : d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let v = n / 1024
  let u = 0
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024
    u++
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[u]}`
}

export const count = (n: number) => n.toLocaleString()
export const plural = (n: number, one: string, many = `${one}s`) =>
  `${count(n)} ${n === 1 ? one : many}`
