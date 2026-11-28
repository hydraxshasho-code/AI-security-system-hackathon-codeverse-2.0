::: {align="center"}
# TRUSTFABRIC NEXUS

### Intelligence Without Blind Trust

**A Zero-Trust Security Platform for Autonomous AI Agents**

A unified security gateway and command environment designed to verify
agent identity, enforce permissions, monitor sensitive data movement,
detect suspicious activity, coordinate response, and preserve
tamper-evident evidence.

[Overview](#overview) · [Architecture](#architecture) · [Core
capabilities](#core-capabilities) · [Getting started](#getting-started)
· [Configuration](#configuration) · [Security model](#security-model) ·
[Project status](#project-status)
:::Project naming: The Codeverse presentation uses the name
DEADLOCK. The source repository and application metadata currently
identify the platform as TRUSTFABRIC NEXUS. This README uses
TRUSTFABRIC NEXUS to match the codebase. If DEADLOCK is the final
product name, update the repository title, application branding, and
documentation consistently before publishing.

Overview
Autonomous AI agents can call tools, access enterprise resources,
delegate tasks, and move data as part of multi-step workflows.
Traditional security controls are often centred on human users, static
credentials, and network boundaries. Agentic systems introduce
additional questions:
- Which agent is making this request?
- Is the agent authorised to access this resource and perform this
  action?
- Is the requested data movement permitted?
- Does the activity indicate suspicious or abnormal behaviour?
- Was a response actually enforced, rather than merely acknowledged?
- Can investigators verify what happened afterwards?
TRUSTFABRIC NEXUS is a prototype security platform built to explore
these challenges through a central security gateway, agent identity and
delegation controls, data-flow enforcement, threat intelligence,
response orchestration, independent verification, and an auditable
evidence trail.

The application combines a React-based operational interface with a
Three.js 3D command environment and a TypeScript/Express security
runtime. Google Gemini is used for advisory AI capabilities; security
enforcement is designed to remain deterministic and policy-driven rather
than delegated to an LLM.
Core capabilities
  Area                                What it is designed to do
  Command Center                  Present security posture, agents,
resources, events, and operational
status in one interface.

  Agent Universe                  Explore agent identities, trust
information, activity, tasks, and
relationships.

  Delegate Zero                   Manage agent identity, credentials,
delegation, and authorisation
checks.

  DataShadow                      Classify data and evaluate whether
an agent may move or export it to a
destination.

  PhantomNet                      Represent deception and
canary-based threat detection
workflows.

  Unified AI Risk Intelligence    Correlate security signals and
present risk and behavioural
intelligence.

  Attack Simulation               Run controlled synthetic security
scenarios and inspect their
outcomes.

  ProofLoop                       Independently verify selected
response state changes rather than
relying only on a successful API
response.

  Oracle Zero / Evidence Vault    Maintain audit and evidence records
with SHA-256 hash-chain integrity
checks.

  Policy Architect                Inspect and manage policy-oriented
security controls.

  Analytics                       Visualise operational and security
telemetry.
System Configuration            Inspect runtime configuration and
integration readiness.
Names and screens describe the platform's capabilities and workflows.
Whether an integration is active depends on runtime configuration and
the connected services.
Architecture
At a high level, a protected agent action follows this path:
Autonomous AI Agent / Tool Request
              |
              v
       Security Gateway
              |
      +-------+--------+
      |       |        |
      v       v        v
 Delegate  DataShadow PhantomNet
  Zero     Data/Egress  Deception
 Identity  Controls    Signals
      |       |        |
      +-------+--------+
              |
              v
     Unified Intelligence
   Risk & Behaviour Analysis
              |
              v
   Policy / Response Decision
              |
              v
   Response Orchestration
              |
              v
       ProofLoop
   Independent Verification
              |
              v
       Oracle Zero
  Tamper-Evident Audit Ledger
              |
              v
      Evidence / Reporting
Technology stack
Frontend - React 19 and TypeScript - Vite - Three.js for interactive
3D visualisation - Tailwind CSS - Lucide React icons

Backend - Node.js and TypeScript - Express - REST API routes under
/api/v1 - WebSocket support for real-time communication - Zod for
schema validation

AI and cloud integrations - Google Gemini via the Google GenAI SDK -
Firebase Authentication - Firestore integration (optional; runtime can
operate with in-process state when cloud persistence is not configured)

Testing and security tooling - Vitest - Supertest - ESLint -
Dedicated security scanning scripts - Firestore rules tests
Security workflow
The platform is organised around an attack-to-evidence lifecycle:
1. Request --- an agent or synthetic test actor submits an action.
2. Identity and authorisation --- the gateway evaluates the actor's
   identity, credential, permissions, and requested operation.
3. Data and threat inspection --- data classification, egress
   rules, deception signals, and other security checks contribute to
   the decision.
4. Decision --- deterministic policy logic allows or denies the
   action. The intended default for invalid or unauthorised operations
   is fail-closed.
5. Response --- configured response workflows can coordinate
   containment and may require human approval.
6. Verification --- ProofLoop checks the resulting state
   independently for supported workflows.
7. Evidence --- Oracle Zero records audit evidence and supports
   hash-chain integrity verification.
Gemini-generated explanations or recommendations are advisory. They are
not intended to override deterministic gateway authorisation decisions.
Getting started
Prerequisites
- A recent Node.js release compatible with the Vite version used by
  this project
- npm
- Git
- A Gemini API key for features that call Gemini
- Firebase project credentials/configuration if using Firebase
  Authentication or Firestore
1. Clone the repository
git clone https://github.com/<your-username>/<your-repository>.git
cd <your-repository>
Replace the repository URL with your GitHub repository URL.
2. Install dependencies
npm install
3. Configure environment variables
Copy the example configuration:
cp .env.example .env
On Windows PowerShell:
Copy-Item .env.example .env
Edit .env and set the values required for your environment. At
minimum, configure a Gemini API key if you intend to use Gemini-backed
functionality:
GEMINI_API_KEY=your_gemini_api_key
Do not commit .env or paste secrets into source files, screenshots,
issues, or public logs. The repository's .env.example documents the
available configuration options and their defaults.
4. Start the application
npm run dev
The development command starts the Node.js/Express application and its
Vite development middleware. Open the local URL printed in the terminal.
5. Build for production
npm run build
Then start the production server with appropriately configured
production environment variables:
npm start
Production startup expects the production build output to exist and
validates security-sensitive configuration. Do not use development
fallback secrets in production.
Configuration
The root .env.example is the source of truth for supported environment
variables. Important settings include:
  Variable                             Purpose
  GEMINI_API_KEY                     Server-side Gemini API access.

  APP_URL                            Public application URL, where
applicable.

  VITE_API_BASE_URL                  Optional frontend API base URL;
blank uses same-origin API paths.

  TRUSTFABRIC_ENV                    Runtime environment, such as
development or production.

  TRUSTFABRIC_ADMIN_KEY              Server-side administrative/legacy
key. Keep secret; never expose it
through a VITE_ variable.

  TRUSTFABRIC_SESSION_SECRET         Server-side session signing secret.

  TRUSTFABRIC_CORS_ORIGINS           Explicit comma-separated CORS
origin allowlist.

  TRUSTFABRIC_SEED_DEMO_DATA         Enables synthetic demo data in
controlled non-production
environments only.

  TRUSTFABRIC_REDIS_URL              Optional Redis integration for
distributed capabilities.

  TRUSTFABRIC_KMS_PROVIDER           Key-management provider selection.

  TRUSTFABRIC_MFA_ENFORCEMENT_MODE   MFA enforcement configuration.

  TRUSTFABRIC_SANDBOX_MODE           Sandbox execution mode selection.
TRUSTFABRIC_BACKUP_PROVIDER        Optional external backup provider.
Many enterprise integrations are optional in development. If they are
not provisioned, the application may report an UNCONFIGURED or
DEGRADED status. A module or configuration option in the code does
not, by itself, mean the corresponding external service is connected.
Production configuration reminders
- Set both NODE_ENV=production and TRUSTFABRIC_ENV=production.
- Generate strong, unique values for TRUSTFABRIC_ADMIN_KEY and
  TRUSTFABRIC_SESSION_SECRET.
- Configure explicit trusted proxy settings where applicable.
- Use a restrictive CORS allowlist; do not use *.
- Keep demo data seeding disabled.
- Configure and verify persistent storage, Redis, KMS, MFA, sandbox,
  telemetry, and backup integrations before relying on them.
- Store secrets in the hosting provider's secret manager or
  environment configuration, not in Git.
Available scripts
  Command                           Description
  npm run dev                     Start the application in development mode.
npm run build                   Build the frontend using Vite.
npm start                       Start the production server.
npm run start:prod              Start the production server through tsx.
npm run lint                    Run TypeScript checking.
npm test                        Run the Vitest test suite.
npm run lint:rules              Lint Firestore security rules.
npm run security:secrets        Run the secrets scan.
npm run security:dependencies   Run the dependency scan.
npm run security:static         Run the static security scan.
npm run security:scan           Run the configured security scan sequence.
npm run security:tests          Run selected security-focused tests.
npm run security:full           Run the full security script.

Run the relevant checks before submitting changes:
npm run lint
npm test
npm run security:scan
Project structure
.
├── src/
│   ├── components/
│   │   ├── navigation/       # Main application navigation
│   │   ├── three/             # Three.js 3D environments and graphs
│   │   └── views/             # Product modules and operational screens
│   ├── services/              # Frontend API and synchronisation services
│   └── data/                  # Frontend data models and demo data
├── server/
│   ├── routes/                # Express API route handlers
│   ├── services/              # Security, identity, risk and runtime services
│   ├── security/              # Security middleware and helpers
│   ├── app.ts                 # Express application composition
│   └── config.ts              # Runtime configuration and validation
├── backend/                   # Isolated legacy Python reference backend
├── docs/
│   ├── HACKATHON_SLIDES.md
│   ├── JUDGE_DEMO_SCRIPT.md
│   ├── JUDGE_QA_PREPARATION.md
│   ├── STAGE5F_READINESS_CHECKLIST.md
│   └── STAGE5F_VERIFICATION_MATRIX.md
├── tests/                     # Automated tests
├── .env.example               # Root environment template
├── server.ts                  # Application entry point
├── package.json
└── README.md
Important: The backend/ directory contains a legacy FastAPI
reference implementation. Its own documentation marks it as isolated
and non-authoritative. The authoritative application runtime is the
root Node.js/Express server (server.ts and server/). Do not deploy
the legacy Python backend as a second production API.

Project status and scope
TRUSTFABRIC NEXUS is an evolving hackathon prototype. The repository
contains frontend modules, a Node.js/Express security runtime,
security-oriented services, tests, and optional cloud integration
points.

The following distinctions are important when evaluating or
demonstrating the project:
- Synthetic demonstrations: Agent actors and adversarial scenarios
  used in controlled demos may be synthetic. They are not evidence of
  integration with real enterprise agents or external financial
  systems.
- Runtime state: The platform can operate with process-local
  in-memory state when optional persistent cloud services are not
  configured. In-memory state is not durable across restarts.
- Optional integrations: Redis, cloud KMS, enforced MFA,
  Docker-based sandboxing, external SIEM forwarding, and off-host
  backups require their corresponding infrastructure and credentials.
- RAG/vector storage: The current secure RAG implementation
  includes an in-memory synthetic vector abstraction; do not describe
  it as a production external vector database unless that integration
  has been added and verified.
- AI authority: Gemini is used for advisory/explanatory
  functionality. Deterministic policy code remains responsible for
  security allow/deny decisions.
Only describe a capability as live or production-ready after
verifying it in the target deployment.
Documentation
Additional project material is available in [](docs/):
- [Hackathon presentation content](docs/HACKATHON_SLIDES.md)
- [Judge demonstration script](docs/JUDGE_DEMO_SCRIPT.md)
- [Technical judge Q&A](docs/JUDGE_QA_PREPARATION.md)
- [Readiness checklist](docs/STAGE5F_READINESS_CHECKLIST.md)
- [Verification matrix](docs/STAGE5F_VERIFICATION_MATRIX.md)
Contributing
Contributions, bug reports, and suggestions are welcome.
1. Create a feature branch.
2. Keep changes focused and document configuration changes.
3. Add or update tests for behaviour changes.
4. Run linting, tests, and relevant security checks.
5. Open a pull request describing the change, its security impact, and
   how it was tested.
Do not submit credentials, private keys, production data, or real
personal information in commits or issues.
Security
Please do not report exploitable vulnerabilities in public issues.
Contact the project maintainers privately with a concise description,
affected component, reproduction steps, and potential impact.

Never test attack scenarios against systems you do not own or have
explicit permission to assess. Use the platform's synthetic demo actors
and isolated test environment.
License
No license file was present in the supplied project archive. Add a
LICENSE file before describing this repository as open source. Until a
license is selected and added, all rights remain with the copyright
holder and standard copyright restrictions apply.
::: {align="center"}
**TRUSTFABRIC NEXUS**\
*Intelligence Without Blind Trust.*
:::<img width="1275" height="887" alt="image" src="https://github.com/user-attachments/assets/62a19ed5-6cdf-4906-bb04-f65e43ddd9e2" />
