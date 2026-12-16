import Link from "next/link"

import { CodeBlock } from "./_components/code-block"
import { Footer } from "./_components/footer"
import { Nav } from "./_components/nav"

const INSTALL_SCRIPT =
  "curl -fsSL https://raw.githubusercontent.com/guneet-xyz/obscuro/main/install.sh | sh"

const AGENT_PROMPT =
  "Read https://guneet-xyz.github.io/obscuro/agents.md and follow it for secrets in this repo."

const trustItems = [
  "Argon2id + AES-256-GCM (v2 AAD)",
  "Cosign-signed static binaries",
  "Zero SaaS / Git-native",
  "macOS, Linux & Windows",
  "MIT",
]

const steps = [
  {
    title: "You store",
    description:
      "Create the vault, add secrets per namespace, and store the password in your OS keychain or managed password file (--backend file) for headless Linux, containers, and CI.",
    code: "obscuro init\nobscuro set API_KEY -n prod",
  },
  {
    title: "Agents reference",
    description:
      "Agents list namespaces and secret names with no password, and validate templates before deploy.",
    code: "obscuro namespace list\nobscuro inject -n prod --check < app.yaml",
  },
  {
    title: "Agents run",
    description:
      "Secrets go straight into the process or deploy tool—never stdout, logs, or transcripts.",
    code: "obscuro run -n prod -- npm test\nobscuro inject -n prod --strict < app.yaml | kubectl apply -f -",
  },
]

const reasons = [
  {
    title: "Values stay out of context",
    description:
      "list, namespace list, inject --check, run, and inject --strict let agents inspect, validate, and deploy without printing values into transcripts or logs.",
  },
  {
    title: "Non-interactive everywhere",
    description:
      "Store the master password in your OS keychain on laptops, or use the managed password-file backend (--backend file) on headless Linux, containers, and CI with no TTY.",
  },
  {
    title: "Generate, import, and move safely",
    description:
      "Generate random secrets in-process (obscuro set KEY --generate), bulk-import .env files (obscuro import), and rename or move keys across namespaces with obscuro mv.",
  },
  {
    title: "Strict v2 crypto & key rotation",
    description:
      "Enforce authenticated v2 AAD ciphertexts across the vault (obscuro migrate --enforce-v2) and rotate the master password and Argon2id salt vault-wide (obscuro rekey).",
  },
]

export default function Home() {
  return (
    <>
      <Nav />
      <main className="mx-auto w-full max-w-4xl px-6">
        <section className="py-16 sm:py-20" aria-labelledby="hero-heading">
          <h1
            id="hero-heading"
            className="font-display text-4xl/tight font-semibold tracking-tight sm:text-5xl/tight"
          >
            Secrets your agents can use,
            <br />
            <span className="text-terminal">without reading them.</span>
          </h1>
          <p className="mt-5 max-w-xl text-base/relaxed text-muted-foreground">
            Obscuro keeps encrypted secrets in your repository. AI coding agents
            can discover, reference, validate, and deploy with them while the
            values stay out of their context.
          </p>
          <div className="mt-6 flex flex-wrap items-center gap-5 text-sm">
            <Link
              href="/docs"
              className="inline-flex rounded-md bg-primary px-4 py-2 font-medium text-primary-foreground transition-colors hover:bg-primary/90"
            >
              Read the docs
            </Link>
            <Link
              href="/docs/agents"
              className="text-muted-foreground transition-colors hover:text-foreground"
            >
              Agent guide
            </Link>
            <a
              href="https://github.com/guneet-xyz/obscuro/blob/main/skills/obscuro/SKILL.md"
              className="text-muted-foreground transition-colors hover:text-foreground"
            >
              Agent Skill
            </a>
          </div>
          <ul
            aria-label="Security and platform guarantees"
            className="mt-8 flex flex-wrap items-center gap-x-2.5 gap-y-1.5 border-y border-border py-3 font-mono text-xs text-muted-foreground"
          >
            {trustItems.map((item, index) => (
              <li key={item} className="flex items-center gap-2.5">
                {index > 0 && (
                  <span aria-hidden="true" className="text-border">
                    ·
                  </span>
                )}
                <span>{item}</span>
              </li>
            ))}
          </ul>
          <div className="mt-8 grid gap-6">
            <div>
              <h2 className="mb-3 text-sm font-medium">Install</h2>
              <CodeBlock code={INSTALL_SCRIPT} />
            </div>
            <div>
              <h2 className="mb-3 text-sm font-medium">Tell your agent</h2>
              <CodeBlock code={AGENT_PROMPT} prompt={false} />
              <p className="mt-2 text-xs text-muted-foreground">
                Or install the reusable Agent Skill from{" "}
                <a
                  href="https://github.com/guneet-xyz/obscuro/blob/main/skills/obscuro/SKILL.md"
                  className="font-mono underline hover:text-terminal"
                >
                  skills/obscuro/SKILL.md
                </a>{" "}
                in{" "}
                <a
                  href="https://github.com/guneet-xyz/obscuro"
                  className="font-mono underline hover:text-terminal"
                >
                  guneet-xyz/obscuro
                </a>
                .
              </p>
            </div>
          </div>
        </section>

        <section
          className="border-t border-border py-10 sm:py-12"
          aria-labelledby="how-it-works-heading"
        >
          <h2 id="how-it-works-heading" className="text-xl font-semibold">
            How it works
          </h2>
          <ol className="mt-6 grid gap-6 md:grid-cols-3">
            {steps.map((step, index) => (
              <li key={step.title} className="min-w-0">
                <h3 className="text-sm font-medium">
                  <span className="mr-2 text-muted-foreground">
                    {index + 1}.
                  </span>
                  {step.title}
                </h3>
                <p className="mt-2 mb-3 text-sm/relaxed text-muted-foreground">
                  {step.description}
                </p>
                <CodeBlock code={step.code} prompt={false} />
              </li>
            ))}
          </ol>
          <p className="mt-6 text-sm/relaxed text-muted-foreground">
            Commit the encrypted vault and your templates, never decrypted
            output.
          </p>
        </section>

        <section
          className="border-t border-border py-10 sm:py-12"
          aria-labelledby="agents-heading"
        >
          <h2 id="agents-heading" className="text-xl font-semibold">
            Built for coding agents
          </h2>
          <ul className="mt-6 grid gap-6 sm:grid-cols-2">
            {reasons.map((reason) => (
              <li key={reason.title}>
                <h3 className="text-sm font-medium">{reason.title}</h3>
                <p className="mt-2 text-sm/relaxed text-muted-foreground">
                  {reason.description}
                </p>
              </li>
            ))}
          </ul>
          <p className="mt-6 text-sm/relaxed text-muted-foreground">
            Agent rules are a convention, not a sandbox. Read the{" "}
            <Link href="/docs/agents" className="underline hover:text-terminal">
              agent guide
            </Link>
            , fetch the plain{" "}
            <a
              href={`${process.env.NEXT_PUBLIC_BASE_PATH || ""}/agents.md`}
              className="underline hover:text-terminal"
            >
              agents.md
            </a>
            , or load{" "}
            <a
              href="https://github.com/guneet-xyz/obscuro/blob/main/skills/obscuro/SKILL.md"
              className="font-mono underline hover:text-terminal"
            >
              skills/obscuro/SKILL.md
            </a>
            .
          </p>
          <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
            <span className="text-muted-foreground">Guides</span>
            <Link
              href="/docs/guides/docker-compose"
              className="transition-colors hover:text-terminal"
            >
              Docker Compose
            </Link>
            <Link
              href="/docs/guides/kubernetes"
              className="transition-colors hover:text-terminal"
            >
              Kubernetes
            </Link>
            <Link
              href="/docs/guides/helm-integration"
              className="transition-colors hover:text-terminal"
            >
              Helm
            </Link>
            <Link
              href="/docs/namespaces"
              className="transition-colors hover:text-terminal"
            >
              Namespaces
            </Link>
          </div>
        </section>
      </main>
      <Footer />
    </>
  )
}
