// The one article branch pattern: the hand-made content/blog-<slug> form and the CMS intake cms/blog/<slug> form.
export const ARTICLE_BRANCH_RE = /^(?:content\/blog-[a-z0-9-]{1,80}|cms\/blog\/[a-z0-9][a-z0-9-]{0,99})$/

export function isCmsBranch(b: string): boolean {
  return b.startsWith('cms/blog/') && ARTICLE_BRANCH_RE.test(b)
}
