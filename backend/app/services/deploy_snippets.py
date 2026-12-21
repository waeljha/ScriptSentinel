"""Copy-ready CSP collector setup and platform deployment snippets (Cloudflare, Vercel, Netlify, GitHub)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class PlatformSnippet:
    """Single copyable integration snippet for a hosting or CI platform."""

    platform: str
    title: str
    filename: str
    language: str
    description: str
    code: str


def build_csp_setup_snippets(
    *,
    collector_url: str,
    store_id: str,
    domain: str,
    api_base_url: str,
) -> list[PlatformSnippet]:
    """Generate ready-to-copy CSP headers and deploy configs tailored to a project."""
    csp_header_value = (
        "default-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        f"report-uri {collector_url}; "
        "report-to csp-endpoint"
    )
    reporting_endpoints_value = f'csp-endpoint="{collector_url}"'

    http_headers_code = (
        f"Reporting-Endpoints: {reporting_endpoints_value}\n"
        f"Content-Security-Policy-Report-Only: {csp_header_value}"
    )

    cloudflare_code = (
        f"# 1) Cloudflare Pages — fichier public/_headers\n"
        f"/*\n"
        f"  Reporting-Endpoints: {reporting_endpoints_value}\n"
        f"  Content-Security-Policy-Report-Only: {csp_header_value}\n\n"
        f"// 2) Ou via un Cloudflare Worker\n"
        f"export default {{\n"
        f"  async fetch(request, env, ctx) {{\n"
        f"    const response = await fetch(request);\n"
        f"    const headers = new Headers(response.headers);\n"
        f'    headers.set("Reporting-Endpoints", \'{reporting_endpoints_value}\');\n'
        f'    headers.set("Content-Security-Policy-Report-Only", "{csp_header_value}");\n'
        f"    return new Response(response.body, {{ status: response.status, headers }});\n"
        f"  }},\n"
        f"}};"
    )

    vercel_code = (
        "{\n"
        '  "headers": [\n'
        "    {\n"
        '      "source": "/(.*)",\n'
        '      "headers": [\n'
        "        {\n"
        '          "key": "Reporting-Endpoints",\n'
        f'          "value": "{reporting_endpoints_value.replace(chr(34), chr(92) + chr(34))}"\n'
        "        },\n"
        "        {\n"
        '          "key": "Content-Security-Policy-Report-Only",\n'
        f'          "value": "{csp_header_value}"\n'
        "        }\n"
        "      ]\n"
        "    }\n"
        "  ]\n"
        "}"
    )

    netlify_code = (
        "[[headers]]\n"
        '  for = "/*"\n'
        "  [headers.values]\n"
        f"    Reporting-Endpoints = '{reporting_endpoints_value}'\n"
        f'    Content-Security-Policy-Report-Only = "{csp_header_value}"'
    )

    github_actions_code = (
        "name: ScriptSentinel CSP PR Check\n"
        "on:\n"
        "  pull_request:\n"
        "    paths:\n"
        '      - "vercel.json"\n'
        '      - "netlify.toml"\n'
        '      - "public/_headers"\n'
        '      - "next.config.*"\n'
        '      - "**/*csp*"\n'
        "permissions:\n"
        "  pull-requests: write\n"
        "  contents: read\n"
        "jobs:\n"
        "  csp-check:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          fetch-depth: 0\n"
        "      - name: Analyze CSP diff via ScriptSentinel\n"
        "        env:\n"
        "          SS_API_KEY: ${{ secrets.SCRIPTSENTINEL_API_KEY }}\n"
        f"          SS_API_URL: {api_base_url.rstrip('/')}\n"
        f"          SS_STORE_ID: {store_id}\n"
        "          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n"
        "          PR_NUM: ${{ github.event.pull_request.number }}\n"
        "        run: |\n"
        '          git diff origin/${{ github.base_ref }}...HEAD > pr.diff\n'
        '          jq -Rs \'{diff_text: ., pr_number: (env.PR_NUM | tonumber?)}\' pr.diff > payload.json\n'
        '          curl -sS -X POST "$SS_API_URL/api/v1/stores/$SS_STORE_ID/csp/pr-check" \\\n'
        '            -H "Content-Type: application/json" \\\n'
        '            -H "X-API-Key: $SS_API_KEY" \\\n'
        "            -d @payload.json > result.json\n"
        "          jq -r '.markdown_comment' result.json > comment.md\n"
        "          gh pr comment ${{ github.event.pull_request.number }} --body-file comment.md\n"
        '          VERDICT=$(jq -r \'.verdict\' result.json)\n'
        '          test "$VERDICT" != "fail"'
    )

    return [
        PlatformSnippet(
            platform="http",
            title="En-têtes HTTP standards (report-uri + report-to)",
            filename="HTTP Response Headers",
            language="http",
            description=(
                f"Active la collecte en mode Report-Only sur {domain} avec double compatibilité "
                "report-uri et Reporting API (report-to)."
            ),
            code=http_headers_code,
        ),
        PlatformSnippet(
            platform="cloudflare",
            title="Cloudflare Pages / Workers",
            filename="public/_headers ou worker.ts",
            language="typescript",
            description="Déploie les en-têtes CSP sans modifier votre backend applicatif.",
            code=cloudflare_code,
        ),
        PlatformSnippet(
            platform="vercel",
            title="Vercel (vercel.json)",
            filename="vercel.json",
            language="json",
            description="Configuration directe des en-têtes CSP pour projets Next.js ou statiques sur Vercel.",
            code=vercel_code,
        ),
        PlatformSnippet(
            platform="netlify",
            title="Netlify (netlify.toml)",
            filename="netlify.toml",
            language="toml",
            description="Déclaration des en-têtes Reporting-Endpoints et CSP dans Netlify.",
            code=netlify_code,
        ),
        PlatformSnippet(
            platform="github_actions",
            title="GitHub Actions — Contrôle de Pull Request CSP",
            filename=".github/workflows/csp-check.yml",
            language="yaml",
            description="Analyse automatiquement les changements CSP dans chaque PR et publie un résumé lisible.",
            code=github_actions_code,
        ),
    ]
