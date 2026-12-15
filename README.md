# OpenAPI Breaking-Diff Gate

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-OpenAPI%20Breaking--Diff%20Gate-purple?logo=github)](https://github.com/marketplace/actions/openapi-breaking-diff-gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Python%20stdlib)-brightgreen)]()

Deterministic OpenAPI 3.x breaking-change detector, SemVer bump calculator, and API security contract gate. Runs in **under 2 seconds** on GitHub Runners with **zero external pip dependencies** and supports both JSON and YAML OpenAPI specs.

## Quickstart

```yaml
name: OpenAPI Breaking-Diff Gate

on:
  pull_request:
    paths:
      - 'openapi/**'

jobs:
  api-contract:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Diff OpenAPI Contract
        uses: leijiexuray-art/openapi-breaking-diff-gate-action@v1
        with:
          base_spec: 'openapi/v1.json'
          head_spec: 'openapi/v2.json'
          fail_on_breaking: 'true'
```

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `base_spec` | *(required)* | Path to the base (old) OpenAPI 3.x spec (JSON or YAML). |
| `head_spec` | *(required)* | Path to the head (new) OpenAPI 3.x spec (JSON or YAML). |
| `fail_on_breaking` | `true` | Exit non-zero (`BLOCK`) if any breaking change is found. |
| `license_key` | `""` | Optional PriceGate Pro license key. |

## Outputs

| Output | Description |
| :--- | :--- |
| `semver_bump` | Recommended SemVer bump: `major`, `minor`, `patch`, or `none`. |
| `breaking_count` | Number of breaking API changes detected. |
| `security_count` | Number of API security warnings detected. |
| `verdict` | Gate verdict: `PASS`, `WARN`, `BLOCK`, or `FAIL_CLOSED`. |

## Built-in Deterministic Rules

| Rule ID | Severity | What It Catches |
| :--- | :--- | :--- |
| `API-REMOVED-PATH` | `BREAKING` | An existing endpoint path was removed. |
| `API-REMOVED-METHOD` | `BREAKING` | An HTTP method (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`) was removed from a path. |
| `API-NEW-REQUIRED-PARAM` | `BREAKING` | A new required parameter was added or an optional parameter became required. |
| `API-NEW-REQUIRED-BODY-FIELD` | `BREAKING` | A new required field was added to an `application/json` request body. |
| `API-REMOVED-RESPONSE-FIELD` | `BREAKING` | A property was removed from a `200` or `201` JSON response schema. |
| `API-FIELD-TYPE-CHANGED` | `BREAKING` | A request or response property changed its JSON schema `type`. |
| `API-SECURITY-HTTP-SERVER` | `WARNING` | A non-localhost server URL uses insecure `http://` instead of `https://`. |
| `API-SECURITY-UNAUTH-MUTATION` | `WARNING` | A mutating endpoint (`POST`/`PUT`/`PATCH`/`DELETE`) has no `security` requirement. |

## Serverless API & Apify Actor

Need to run OpenAPI breaking-change checks via API, webhook, or multi-repo batch?

- **Apify Actor (Pay-Per-Event)**: [https://apify.com/pricegate/pricegate-9](https://apify.com/pricegate/pricegate-9)

## Pro License

This GitHub Action is MIT-licensed and free for open-source and individual repositories. For organizations needing custom breaking-change waivers, multi-service contract registries, and priority support, configure `license_key` or contact PriceGate Pro.
