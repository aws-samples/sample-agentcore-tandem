# Third-party licenses

Tandem is licensed under MIT-0 (see `LICENSE`). It uses the third-party software below. Versions are the ones pinned, with
hashes, in `uv.lock`; the licence of each package is read from its published metadata. Keep this file in step with
`uv.lock` when you update dependencies. The full licence text of a package is in the package itself.

## Vendored in the repository

These two libraries are served by the web chat from Tandem's own origin. Their licences are in `bot/web/static/`.

| Library | Version | License | File |
|---|---|---|---|
| @azure/msal-browser (Microsoft) | 4.30.0 | MIT | `bot/web/static/LICENSE-msal-browser` |
| adaptivecards (Microsoft) | 3.0.6 | MIT | `bot/web/static/LICENSE-adaptivecards` |

## Runtime dependencies (53)

Installed into the Lambda functions and the AgentCore Runtime package.

| Package | Version | License | Source |
|---|---|---|---|
| annotated-types | 0.8.0 | MIT | https://github.com/annotated-types/annotated-types |
| anyio | 4.16.0 | MIT | https://anyio.readthedocs.io/en/latest/ |
| attrs | 26.1.0 | MIT | https://www.attrs.org/ |
| bedrock-agentcore | 1.26.0 | Apache-2.0 | https://github.com/aws/bedrock-agentcore-sdk-python |
| boto3 | 1.44.3 | Apache-2.0 | https://github.com/boto/boto3 |
| botocore | 1.44.3 | Apache-2.0 | https://github.com/boto/botocore |
| certifi | 2026.10.23 | MPL-2.0 | https://github.com/certifi/python-certifi |
| cffi | 2.1.1 | MIT-0 | https://cffi.readthedocs.io/ |
| click | 8.5.1 | BSD-3-Clause | https://click.palletsprojects.com/page/changes/ |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause | https://cryptography.io/en/latest/changelog/ |
| docstring-parser | 0.18.0 | MIT | https://github.com/rr-/docstring_parser |
| h11 | 0.16.0 | MIT | https://github.com/python-hyper/h11 |
| httpcore | 1.0.9 | BSD-3-Clause | https://www.encode.io/httpcore |
| httpcore2 | 2.16.2 | BSD-3-Clause | https://github.com/pydantic/httpx2/blob/main/src/httpcore2/CHANGELOG.md |
| httpx | 0.28.1 | BSD-3-Clause | https://github.com/encode/httpx/blob/master/CHANGELOG.md |
| httpx2 | 2.16.2 | BSD-3-Clause | https://github.com/pydantic/httpx2/blob/main/src/httpx2/CHANGELOG.md |
| httpx2-jsfetch | 1.0 | BSD-3-Clause | https://pypi.org/project/httpx2-jsfetch/ |
| idna | 3.20 | BSD-3-Clause | https://github.com/kjd/idna/blob/master/HISTORY.md |
| jmespath | 1.1.0 | MIT | https://github.com/jmespath/jmespath.py |
| jsonschema | 4.26.0 | MIT | https://github.com/python-jsonschema/jsonschema |
| jsonschema-specifications | 2025.9.1 | MIT | https://jsonschema-specifications.readthedocs.io/ |
| mcp | 2.3.0 | MIT | https://modelcontextprotocol.io |
| mcp-types | 2.3.0 | MIT | https://modelcontextprotocol.io |
| opentelemetry-api | 1.45.2 | Apache-2.0 | https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-api |
| opentelemetry-instrumentation | 0.66b2 | Apache-2.0 | https://github.com/open-telemetry/opentelemetry-python-contrib/tree/main/opentelemetry-instrumentation |
| opentelemetry-instrumentation-threading | 0.66b2 | Apache-2.0 | https://github.com/open-telemetry/opentelemetry-python-contrib/instrumentation/opentelemetry-instrumentation-threading |
| opentelemetry-sdk | 1.45.2 | Apache-2.0 | https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-sdk |
| opentelemetry-semantic-conventions | 0.66b2 | Apache-2.0 | https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-semantic-conventions |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause | https://packaging.pypa.io/ |
| pycparser | 3.12 | BSD-3-Clause | https://github.com/eliben/pycparser |
| pydantic | 2.14.3 | MIT | https://github.com/pydantic/pydantic |
| pydantic-core | 2.50.4 | MIT | https://github.com/pydantic/pydantic |
| pyjwt | 2.15.1 | MIT | https://github.com/jpadilla/pyjwt |
| python-dateutil | 2.9.0.post0 | Apache-2.0 OR BSD-3-Clause | https://github.com/dateutil/dateutil |
| python-multipart | 0.0.34 | Apache-2.0 | https://github.com/Kludex/python-multipart |
| pywin32 | 312 | PSF-2.0 | https://github.com/mhammond/pywin32 |
| pyyaml | 6.0.3 | MIT | https://pyyaml.org/ |
| referencing | 0.37.0 | MIT | https://referencing.readthedocs.io/ |
| rpds-py | 2026.9.1 | MIT | https://rpds.readthedocs.io/ |
| s3transfer | 0.19.3 | Apache-2.0 | https://github.com/boto/s3transfer |
| six | 1.17.0 | MIT | https://github.com/benjaminp/six |
| sse-starlette | 3.7.0 | BSD-3-Clause | https://github.com/sysid/sse-starlette |
| starlette | 1.10.0 | BSD-3-Clause | https://github.com/Kludex/starlette |
| strands-agents | 1.65.0 | Apache-2.0 | https://github.com/strands-agents/harness-sdk |
| truststore | 0.10.5 | MIT | https://truststore.readthedocs.io |
| typing-extensions | 4.16.0 | PSF-2.0 | https://github.com/python/typing_extensions/issues |
| typing-inspection | 0.4.5 | MIT | https://github.com/pydantic/typing-inspection |
| tzdata | 2026.6 | Apache-2.0 | https://github.com/python/tzdata |
| urllib3 | 2.8.0 | MIT | https://github.com/urllib3/urllib3/blob/main/CHANGES.rst |
| uvicorn | 0.54.0 | BSD-3-Clause | https://uvicorn.dev/release-notes |
| watchdog | 6.0.0 | Apache-2.0 | https://github.com/gorakhargosh/watchdog |
| websockets | 17.4 | BSD-3-Clause | https://github.com/python-websockets/websockets |
| wrapt | 2.5.2 | BSD-2-Clause | https://github.com/GrahamDumpleton/wrapt |

## Build, test and infrastructure dependencies (15)

Used on the machine that tests and deploys the sample. They are not packaged into the Lambda functions or the Runtime.

| Package | Version | License | Source |
|---|---|---|---|
| aws-cdk-asset-awscli-v1 | 2.2.292 | Apache-2.0 | https://github.com/cdklabs/awscdk-asset-awscli#readme |
| aws-cdk-asset-node-proxy-agent-v6 | 2.1.3 | Apache-2.0 | https://github.com/cdklabs/awscdk-asset-node-proxy-agent#readme |
| aws-cdk-cloud-assembly-schema | 54.26.0 | Apache-2.0 | https://github.com/aws/aws-cdk |
| aws-cdk-lib | 2.272.0 | Apache-2.0 | https://github.com/aws/aws-cdk |
| cattrs | 26.2.1 | MIT | https://catt.rs |
| cdk-nag | 2.38.2 | Apache-2.0 | https://github.com/cdklabs/cdk-nag.git |
| colorama | 0.4.6 | BSD-3-Clause | https://github.com/tartley/colorama |
| constructs | 10.8.1 | Apache-2.0 | https://github.com/aws/constructs |
| iniconfig | 2.3.1 | MIT | https://github.com/pytest-dev/iniconfig |
| jsii | 1.143.0 | Apache-2.0 | https://github.com/aws/jsii |
| pluggy | 1.7.0 | MIT | https://github.com/pytest-dev/pluggy |
| publication | 0.0.3 | MIT | https://github.com/glyph/publication |
| pygments | 2.21.0 | BSD-2-Clause | https://pygments.org |
| pytest | 9.2.0 | MIT | https://docs.pytest.org/en/stable/changelog.html |
| typeguard | 2.13.3 | MIT | https://github.com/agronholm/typeguard |

## Notes

- `certifi` is licensed under MPL-2.0, a file-level copyleft licence. Tandem uses it unmodified, as a dependency installed
  at build time, and does not copy or change its files.
- The architecture diagram uses the AWS Architecture Icons and two Microsoft Azure icons (Microsoft Entra ID and Azure Bot
  Services), which Microsoft permits in architecture diagrams: https://learn.microsoft.com/azure/architecture/icons/
