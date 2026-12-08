# Third-party notices

Exact runtime dependency versions are pinned in the shipped `requirements.txt` and `pyproject.toml` files.

## OWASP Agent Memory Guard

Memory Router depends on `agent-memory-guard`, published by the OWASP Agent Memory Guard project.

The dependency is licensed under the Apache License, Version 2.0. Its license and source notices remain those of the upstream distribution.

OWASP and the OWASP name are associated with the OWASP Foundation. Use of this dependency does not imply endorsement of Memory Router by OWASP or the OWASP Foundation.

## Pebble

Memory Router depends on Pebble for bounded process-pool task execution and worker replacement.

Pebble is licensed under the GNU Lesser General Public License, version 3.0. Its license and source notices remain those of the upstream distribution.

Source: https://github.com/noxdafox/pebble — use the upstream release tag matching the pinned version.

The container includes `/app/licenses/LGPL-3.0.txt` and `/app/licenses/GPL-3.0.txt`.

## pypdf

Memory Router depends on `pypdf` to extract the text of PDF files for knowledge intake.

`pypdf` is licensed under the BSD 3-Clause License. Its license and source notices remain those of the upstream distribution.

Source: https://github.com/py-pdf/pypdf

## croniter

Memory Router depends on `croniter` to read the schedules of knowledge intake pull sources.

`croniter` is licensed under the MIT License. Its license and source notices remain those of the upstream distribution.

Source: https://github.com/pallets-eco/croniter

## Dulwich

Memory Router depends on `dulwich` to fetch the repositories of knowledge intake pull sources.

`dulwich` is dual-licensed under the Apache License 2.0 or the GNU General Public License 2.0 or later. Memory Router uses it under the Apache License 2.0. Its license and source notices remain those of the upstream distribution.

Source: https://github.com/dulwich/dulwich

## MCP Python SDK

Memory Router depends on `mcp`, the Model Context Protocol Python SDK, for the MCP endpoint of the public OAuth edge.

`mcp` is licensed under the MIT License. Its license and source notices remain those of the upstream distribution.

Source: https://github.com/modelcontextprotocol/python-sdk

## Unicode Security Mechanisms

The generated ASCII-confusable map uses Unicode UTS #39 data version 17.0.0.

Source: https://www.unicode.org/Public/17.0.0/security/confusables.txt

Unicode data is licensed under the Unicode License V3. The license text is included at `licenses/UNICODE-3.0.txt`.


## Lucide icons (console UI)

The review console (`ui/`) bundles icons from `lucide-react`.

`lucide-react` is licensed under the ISC License. Some of its icons come from the Feather project, licensed under the MIT License.

The UI build writes the license texts of all bundled dependencies, Lucide included, to `dist/THIRD_PARTY_LICENSES.md`. The npm package `@mickey-kras/memory-router-ui` contains this file.

Source: https://github.com/lucide-icons/lucide
