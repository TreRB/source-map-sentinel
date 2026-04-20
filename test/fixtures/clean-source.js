// Fixture: benign source that should produce no (or only info-severity) findings.

export function add(a, b) {
  return a + b;
}

// Use a public env ref — counts as info only.
const apiBase = import.meta.env.VITE_PUBLIC_API_BASE;

export async function getThing(id) {
  const res = await fetch(`${apiBase}/things/${id}`);
  return res.json();
}
