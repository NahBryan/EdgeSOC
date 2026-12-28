# EdgeSOC: rules for AI assistants

- **Never read `.env` files**, in this project or any other folder. That covers `.env` and
  variants such as `.env.local` or `.env.production`, by any means: file tools, shell commands,
  scripts, searches or scanners that print their contents. If a value is needed, ask the user to
  set it themselves. Templates such as `.env.example` are fine.
