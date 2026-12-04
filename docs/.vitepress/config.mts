import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitepress'

const root = fileURLToPath(new URL('../..', import.meta.url))
const version = readFileSync(`${root}/version.txt`, 'utf8').trim()
const base = process.env.CRYPTSEAL_DOCS_BASE || '/'

export default defineConfig({
  title: 'Cryptseal',
  description: 'Native user-authenticated protection for desktop application data',
  base,
  lang: 'en-US',
  appearance: true,
  head: [['link', {
    rel: 'icon',
    type: 'image/png',
    href: `${base}brand/cryptseal-logo.png`
  }]],
  outDir: `${root}/build/vitepress/site`,
  cacheDir: `${root}/build/vitepress/cache`,
  markdown: {
    config(md) {
      const pythonVersion = version.replace('-alpha.', 'a')
        .replace('-beta.', 'b').replace('-rc.', 'rc')
      const resolveVersion = (text: string) => text
        .replaceAll('@CRYPTSEAL_VERSION@', version)
        .replaceAll('@CRYPTSEAL_PYTHON_VERSION@', pythonVersion)
      md.core.ruler.before('normalize', 'cryptseal-version', state => {
        state.src = resolveVersion(state.src)
      })
      // Imported snippets are loaded during rendering, after core rules run.
      const highlight = md.options.highlight!
      md.options.highlight = (code, language, attributes) =>
        highlight(resolveVersion(code), language, attributes)
    }
  },
  themeConfig: {
    logo: { src: '/brand/cryptseal-logo.png', alt: '' },
    sidebar: [
      {
        text: 'Overview',
        items: [
          { text: 'Introduction', link: '/' },
          { text: 'Setup', link: '/getting-started' },
          { text: 'Features', link: '/features/' },
          { text: 'Protect application data', link: '/usage' }
        ]
      },
      {
        text: 'Features',
        items: [
          {
            text: 'Data protection', link: '/features/data-protection', collapsed: true,
            items: [
              { text: 'Save and reopen secrets', link: '/guides/key-lifecycle' },
              { text: 'Associated data', link: '/guides/associated-data' },
              { text: 'Choose a key provider', link: '/guides/providers' },
              { text: 'Choose a security policy', link: '/guides/choose-policy' },
              { text: 'Manage native prompts', link: '/guides/native-prompts' }
            ]
          },
          {
            text: 'Signing', link: '/features/signing', collapsed: true,
            items: [
              { text: 'Persist a signing credential', link: '/guides/sign-data' },
              { text: 'Verify signatures', link: '/guides/verify-signatures' }
            ]
          }
        ]
      },
      {
        text: 'Concepts',
        items: [
          { text: 'Capabilities and policy', link: '/capabilities' },
          { text: 'Security model', link: '/security' }
        ]
      },
      {
        text: 'Reference',
        items: [
          { text: 'Low-level C ABI', link: '/reference/c' },
          { text: 'C++', link: '/reference/cpp' },
          { text: 'Python', link: '/reference/python' },
          { text: 'Java and Kotlin', link: '/reference/jvm' },
          { text: 'Error statuses', link: '/errors' }
        ]
      },
      { text: 'Project', items: [{ text: 'Build and test', link: '/development' }] }
    ],
    outline: { level: [2, 3], label: 'On this page' },
    socialLinks: [{
      icon: 'github',
      link: 'https://github.com/SteveOberst/Cryptseal',
      ariaLabel: 'View repository on GitHub'
    }],
    search: { provider: 'local' },
    docFooter: { prev: 'Previous page', next: 'Next page' }
  }
})
