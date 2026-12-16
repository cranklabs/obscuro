import type { MetadataRoute } from "next"

import { absolutePageUrl, absoluteUrl } from "@/lib/site"
import { source } from "@/lib/source"

export const dynamic = "force-static"

export default function sitemap(): MetadataRoute.Sitemap {
  const docPages: MetadataRoute.Sitemap = source.getPages().map((page) => ({
    url: absolutePageUrl(page.url),
    changeFrequency: "weekly",
    priority: page.url === "/docs" ? 0.9 : 0.7,
  }))

  return [
    {
      url: absolutePageUrl("/"),
      changeFrequency: "weekly",
      priority: 1,
    },
    {
      url: absoluteUrl("/agents.md"),
      changeFrequency: "weekly",
      priority: 0.8,
    },
    {
      url: absoluteUrl("/llms.txt"),
      changeFrequency: "weekly",
      priority: 0.6,
    },
    ...docPages,
  ]
}
