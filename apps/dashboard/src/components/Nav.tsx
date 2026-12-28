const PAGES = [
  { href: '#/', name: 'Investigations' },
  { href: '#/overview', name: 'Overview' },
  { href: '#/approvals', name: 'Approvals' },
]

export function Nav({ hash }: { hash: string }) {
  const here = PAGES.find((page) => page.href === hash)?.href
  const within = here ?? '#/' // an investigation belongs to the list
  return (
    <nav aria-label="Pages" className="mx-auto flex max-w-6xl gap-4 px-4 pt-4 text-sm">
      {PAGES.map((page) => (
        <a
          key={page.href}
          href={page.href}
          aria-current={page.href === within ? (here ? 'page' : 'true') : undefined}
          className={`link ${page.href === within ? 'underline' : ''}`}
        >
          {page.name}
        </a>
      ))}
    </nav>
  )
}
