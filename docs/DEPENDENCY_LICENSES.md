# Dependency licences

Instra is GPL-3.0-only. Everything that is compiled into the executable has a
licence that allows this. Full texts: [THIRD_PARTY_NOTICES.txt](../THIRD_PARTY_NOTICES.txt),
rebuilt with `scripts/notices.sh` after every dependency change.

| Software | Licence |
|---|---|
| Go standard library, golang.org/x/sys | BSD-3-Clause |
| github.com/BurntSushi/toml | MIT |
| github.com/dustin/go-humanize | MIT |
| github.com/google/uuid | BSD-3-Clause |
| github.com/klauspost/compress | BSD-3-Clause, with parts under Apache-2.0 and MIT |
| github.com/remyoudompheng/bigfft | BSD-3-Clause |
| github.com/spf13/cobra | Apache-2.0 |
| github.com/spf13/pflag | BSD-3-Clause |
| github.com/ulikunitz/xz | BSD-3-Clause |
| go.yaml.in/yaml/v3 | MIT and Apache-2.0 |
| modernc.org/libc, mathutil, memory, sqlite | BSD-3-Clause; SQLite itself is in the public domain |
| mvdan.cc/sh/v3 | BSD-3-Clause |
| react, react-dom, scheduler, react-router, cookie, set-cookie-parser | MIT |
| tailwindcss (base styles in the stylesheet) | MIT |
| lucide-react | ISC, with parts under MIT |

Apache-2.0 is compatible with GPL version 3, but not with version 2. Build and
test tools, such as Vite, TypeScript, ESLint and Playwright, are not distributed.

This is a review by the developers of this project, not legal advice.
