# TRUSTFABRIC NEXUS

### Intelligence Without Blind Trust

**CodeVerse 2.0 Hackathon Project**  
**Team:** CYBER TITANS  
**Project Category:** AI Security · Agentic AI Security · Cybersecurity · Zero-Trust Governance

> \*\*One-line overview:\*\* TRUSTFABRIC NEXUS is a centralized, zero-trust security platform designed to verify, monitor, and control autonomous AI-agent actions before they reach protected enterprise resources.



\---

## Table of Contents

* [The Problem](#-the-problem)
* [Our Solution](#-our-solution)
* [Core Security Modules](#-core-security-modules)
* [How It Works](#-how-it-works)
* [Key Capabilities](#-key-capabilities)
* [Technology Stack](#-technology-stack)
* [Project Architecture](#-project-architecture)
* [Getting Started](#-getting-started)
* [Environment Configuration](#-environment-configuration)
* [Running the Project](#-running-the-project)
* [Demo Scenarios](#-demo-scenarios)
* [Testing](#-testing)
* [Project Structure](#-project-structure)
* [Current Scope and Limitations](#-current-scope-and-limitations)
* [Team CYBER TITANS](#-team-cyber-titans)
* [Acknowledgements](#-acknowledgements)

\---



## The Problem

Autonomous AI agents are moving beyond chat interfaces. They can call tools, interact with APIs, access databases, delegate tasks, and process enterprise information with limited human intervention.

Traditional security controls were primarily designed around human users and conventional applications. In agentic workflows, this creates important risks:

* **Unauthorized access:** An agent may attempt to access a resource outside its assigned permissions.
* **Credential misuse and privilege escalation:** Compromised or misused delegated credentials can enable lateral access.
* **Sensitive data leakage:** An agent may attempt to transfer confidential information to an unapproved destination.
* **Prompt-injection-driven actions:** Malicious instructions in external content may influence an agent's actions.
* **Insufficient accountability:** Without traceable evidence, investigating an agent's decisions and actions becomes difficult.

Organizations need a security layer that evaluates agent actions—not just the identity of the person or application that started them.



## Our Solution

**TRUSTFABRIC NEXUS** introduces a centralized security gateway between autonomous AI agents and protected enterprise resources.

Every important action is evaluated through a zero-trust process. The platform brings together identity and authorization controls, data-loss prevention, deception-based threat detection, response orchestration, independent verification, and tamper-evident audit evidence.

Our guiding principle is simple:

> \*\*Never trust an agent action by default. Verify it, enforce policy, and preserve evidence.\*\*

The platform also provides an interactive 3D command-center experience to help users understand agent activity, protected resources, and security events.



## Core Security Modules

|Module|Responsibility|
|-|-|
|**DELEGATE ZERO**|Agent identity, authentication, delegated permissions, and authorization checks.|
|**DATASHADOW**|Sensitive-data classification and outbound data / egress enforcement.|
|**PHANTOMNET**|Deception and decoy-resource monitoring to surface suspicious interactions.|
|**PROOFLOOP**|Independent verification of security-response outcomes against runtime state.|
|**ORACLE ZERO**|Tamper-evident audit evidence using SHA-256 hash chaining.|

### 

### Why PROOFLOOP matters

A successful API response does not always prove that a security action actually changed the target's state. PROOFLOOP is designed to check the resulting runtime state independently—for example, whether an agent is suspended and its active credentials have been revoked—instead of treating an HTTP success response as sufficient proof.

### 

### Why ORACLE ZERO matters

ORACLE ZERO links evidence records through cryptographic hashes. This makes later modification or reordering of recorded evidence detectable through ledger-integrity verification.

## 

## How It Works

The platform follows an eight-stage security lifecycle:

1. **ATTACK** – An agent or simulated adversarial actor initiates an action.
2. **DETECT** – Identity, data-protection, and deception modules inspect the activity.
3. **ANALYZE** – Security signals are correlated and risk is evaluated.
4. **DECIDE** – Deterministic policy rules determine the permitted response.
5. **RESPOND** – The response orchestrator performs the authorized containment action.
6. **VERIFY** – PROOFLOOP checks the resulting runtime state.
7. **RECORD** – ORACLE ZERO records the evidence in the hash-linked ledger.
8. **REPORT** – The platform presents the outcome and supporting investigation evidence.

```mermaid
flowchart TD
    A\[Autonomous AI Agent] --> B\[Security Gateway]
    B --> C\[DELEGATE ZERO<br/>Identity \& Authorization]
    B --> D\[DATASHADOW<br/>Data \& Egress Inspection]
    B --> E\[PHANTOMNET<br/>Deception Detection]
    C --> F\[Unified Security Decision]
    D --> F
    E --> F
    F --> G{Policy Decision}
    G -->|Allow| H\[Protected Resource / Approved Action]
    G -->|Deny or Contain| I\[Response Orchestrator]
    I --> J\[PROOFLOOP<br/>Independent State Verification]
    H --> K\[ORACLE ZERO<br/>Evidence Ledger]
    J --> K
    K --> L\[Audit Trail \& Security Report]
```

## 

## Key Capabilities

* Centralized gateway for evaluating autonomous-agent actions.
* Agent identity and permission checks.
* Sensitive-data and outbound-transfer inspection.
* Decoy-resource monitoring for suspicious access attempts.
* Policy-driven allow, deny, and containment decisions.
* Response verification against runtime state.
* SHA-256 hash-linked audit evidence.
* Interactive 3D command center and agent/resource visualization.
* Security demonstration modes and guided judge walkthrough.
* AI-assisted explanations through Google Gemini, where configured. AI advisory is not the authority for security decisions.

## 

## Technology Stack

|Layer|Technologies|
|-|-|
|Frontend|React 19, TypeScript, Vite|
|3D Visualization|Three.js / WebGL|
|UI and motion|Tailwind CSS, Motion, Lucide React|
|Backend API|Node.js, Express, TypeScript|
|Real-time communication|WebSockets|
|Data and cloud integration|Firebase / Google Cloud Firestore integration|
|AI integration|Google Gemini via `@google/genai`|
|Validation and testing|Zod, Vitest, Supertest|
|Build tooling|Vite, esbuild, tsx|

**Runtime note:** The authoritative application runtime is the root Node.js / Express server (`server.ts` and `server/`). The `backend/` directory contains an isolated legacy FastAPI reference implementation and is **not** the active application backend. Do not start it as the main server.

## 

## Project Architecture

At a high level, the application is organized into:

* **Presentation layer:** React-based interface, specialized views, and 3D command-center visualization.
* **API and runtime layer:** Express routes and services that handle gateway requests, agents, policies, data protection, threats, audit, and response workflows.
* **Security services:** Identity, authorization, gateway evaluation, data-shadow inspection, deception monitoring, verification, and evidence recording.
* **Integration layer:** Gemini and Firebase-related integrations, with configuration-dependent behavior.
* **Test layer:** Unit and integration tests for key security modules and workflows.

The project includes additional technical documentation in the [`docs/`](docs/) directory, including a judge demo script and hackathon presentation material.

## 

## Getting Started

### 

### Prerequisites

* Node.js and npm (use a version compatible with the dependencies in `package.json`).
* Git.
* A modern browser with WebGL support for the 3D command center.
* Google Gemini API key if you want to enable the Gemini-powered advisory features.
* Firebase configuration only if you are setting up the corresponding cloud integration.

### 1\. Clone the repository

```bash
git clone <YOUR\_REPOSITORY\_URL>
cd <YOUR\_PROJECT\_DIRECTORY>
```

Replace the placeholders with your actual repository URL and folder name.

### 2\. Install dependencies

```bash
npm install
```

### 3\. Create your environment file

```bash
cp .env.example .env
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

### 4\. Configure required secrets

Open `.env` and replace development placeholders with your own values. At minimum, configure strong, unique values for the administrator key and session secret according to the application's configuration requirements.

Never commit `.env` or publish API keys, administrator credentials, session secrets, or service-account credentials.

### 5\. Start the development server

```bash
npm run dev
```

Open the local URL printed in the terminal. The default application/API port is configured by the server configuration; the judge demo documentation uses port `3000`.

## 

## Environment Configuration

The repository includes a root [`.env.example`](.env.example) with the available configuration options.

|Variable|Purpose|
|-|-|
|`GEMINI\_API\_KEY`|Enables the Google Gemini integration where used.|
|`APP\_URL`|Application URL used by configured integrations.|
|`VITE\_API\_BASE\_URL`|Optional frontend API base URL.|
|`TRUSTFABRIC\_ENV`|Runtime environment, such as development.|
|`TRUSTFABRIC\_ADMIN\_KEY`|Administrator access key; replace the placeholder with a strong secret.|
|`TRUSTFABRIC\_SESSION\_SECRET`|Session-signing secret; replace the placeholder with a strong secret.|
|`TRUSTFABRIC\_CORS\_ORIGINS`|Allowed browser origins.|
|`TRUSTFABRIC\_SEED\_DEMO\_DATA`|Controls demo-data seeding where supported.|
|`TRUSTFABRIC\_REDIS\_URL`|Optional Redis connection configuration.|
|`TRUSTFABRIC\_KMS\_\*`|Key-management configuration options.|

The example file contains additional controls for request limits, replay protection, MFA, sandboxing, telemetry, SIEM, and backups. Review it before running the application in a different environment. Do not copy production secrets into a public repository.

## 

## Running the Project

|Command|Description|
|-|-|
|`npm run dev`|Starts the application in development mode.|
|`npm run build`|Builds the frontend and bundles the server.|
|`npm start`|Starts the configured server entry point.|
|`npm test`|Runs the Vitest test suite.|
|`npm run lint`|Runs the TypeScript check configured by the project.|
|`npm run lint:rules`|Runs ESLint against Firestore rules.|

Some commands may require environment configuration or build artifacts. Check the terminal output for configuration errors before the demo.

## 

## Demo Scenarios

The project includes synthetic security scenarios intended for controlled demonstrations:

### Scenario A — Compromised Agent / Credential Impersonation

A synthetic Research agent attempts to use unauthorized access to reach a protected Finance resource. DELEGATE ZERO evaluates the identity and authorization boundary.

### Scenario B — Sensitive Data Exfiltration

An authenticated synthetic agent attempts to send confidential data to an unapproved destination. DATASHADOW evaluates the data classification and egress policy.

### Scenario C — Coordinated Multi-Agent Attack

Multiple synthetic agents perform a coordinated sequence involving delegated access, data staging, and interaction with a decoy resource. The security modules detect and correlate the activity, and the configured response flow demonstrates containment, verification, and evidence recording.

**To present the demo:** Open the command center, navigate to the security demonstration / attack simulation area, and use the guided or Judge View experience where available. The repository's [`docs/JUDGE\_DEMO\_SCRIPT.md`](docs/JUDGE_DEMO_SCRIPT.md) contains the detailed walkthrough.

> Demonstrations use synthetic actors and test data. Do not use real enterprise credentials, production data, or systems you are not authorized to test.

## 

## Testing

Run the automated test suite with:

```bash
npm test
```

The repository also contains focused tests for security modules and Firestore rules. The test suite and its current results may change as the code evolves; run the tests locally and use the latest output when reporting results to judges.

## 

## Project Structure

```text
.
├── backend/                  # Isolated legacy FastAPI reference implementation
├── docs/                     # Hackathon slides, judge demo and technical notes
├── server/
│   ├── routes/               # Express API route modules
│   └── ...                   # Runtime services and security components
├── src/                      # Frontend application source (if present in this checkout)
├── public/                   # Static assets (if present)
├── server.ts                 # Root Node.js application entry point
├── package.json              # Scripts and dependencies
├── .env.example              # Environment variable template
├── firestore.rules           # Firestore security rules
└── README.md
```

The exact set of frontend folders and modules may evolve; inspect the repository tree for the complete implementation.

## 

## Current Scope and Limitations

TRUSTFABRIC NEXUS is being presented as a **CodeVerse 2.0 hackathon prototype**. It demonstrates an approach to agentic-AI security through a working application, synthetic attack scenarios, policy-driven controls, and an interactive visualization.

A hackathon prototype should not be treated as a production security certification. Deployment hardening, infrastructure-specific configuration, external identity-provider integration, operational key management, distributed persistence, and integration with real enterprise agent frameworks require environment-specific setup and further validation.

* Gemini-powered advisory features depend on a valid API key and configured runtime.
* Firebase / Firestore behavior depends on the project's configured environment; local or fallback behavior may differ from a provisioned cloud deployment.
* The isolated Python FastAPI code under `backend/` is retained for reference and is not the authoritative runtime.
* Run the included tests in your own environment before making claims about test counts or performance.

## 

## Team CYBER TITANS

**United by Innovation. Driven by Technology. Securing the Future.**

|Role|Name|
|-|-|
|Team Leader|[Shashwat Shaurya](https://github.com/hydraxshasho-code)|
|Team Member|[Vaibhav Tripathi](https://github.com/Vaibhav-Santosh-Tripathi)|
|Team Member|[Saikat Kundu](https://github.com/kundusaikat770-ctrl)|
|Team Member|[Jay Agarwal](https://github.com/Lionheart1590)|
|Team Member|[Prerak Kailash Dwivedi](https://github.com/prerak-kailash-dwivedi)|

## 

## Acknowledgements

Built for **CodeVerse 2.0 Hackathon** by **Team CYBER TITANS**.

We believe the future of autonomous AI must be innovative, useful, and secure—with every important action accountable and every trust decision verifiable.



