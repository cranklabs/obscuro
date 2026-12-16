import { source } from "./source"

export const SITE_URL = (
  process.env.SITE_URL || "https://guneet-xyz.github.io/obscuro"
).replace(/\/+$/, "")

export function withTrailingSlash(path: string) {
  const [base, hash] = path.split("#", 2)
  const normalized = base.endsWith("/") ? base : `${base}/`
  return hash ? `${normalized}#${hash}` : normalized
}

export function absoluteUrl(path: string) {
  return `${SITE_URL}${path.startsWith("/") ? path : `/${path}`}`
}

export function absolutePageUrl(path: string) {
  return absoluteUrl(withTrailingSlash(path))
}

export async function getPageMarkdown(slug: string[]) {
  const page = source.getPage(slug)
  if (!page) throw new Error(`Missing docs page: /docs/${slug.join("/")}`)

  const raw = await page.data.getText("raw")
  const body = raw
    .replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, "")
    .replace(/\]\((\/docs[^)]*)\)/g, (_, href: string) => {
      return `](${absolutePageUrl(href)})`
    })
    .trim()

  return [
    `# ${page.data.title}`,
    `> ${page.data.description}`,
    `Source: ${absolutePageUrl(page.url)}`,
    body,
  ].join("\n\n")
}
