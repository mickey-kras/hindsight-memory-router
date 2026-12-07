#!/usr/bin/env python3
"""Measure scan latency and peak scanner memory for one concurrency value.

Run it once for each candidate MEMORY_ROUTER_SCANNER_CONCURRENCY value on the
target host and compare the results. `--payload graph` scans a memory graph
response at the router's graph limit instead of a retain request. Use
`--graph-edges-per-node 20` or more for a dense graph, like a real bank. The
router bounds the edges of a graph before its scan, and so does this benchmark.
Linux only: it reads /proc.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import time
from pathlib import Path
from random import Random
from typing import Any
from uuid import UUID

from memory_router import scan_executor
from memory_router.facade_routes import MAX_GRAPH_EDGES, MAX_GRAPH_LIMIT, facade_route
from memory_router.openclaw import bound_graph_edges

_PAGE_KIB = os.sysconf("SC_PAGE_SIZE") // 1024
_BODY = {
    "items": [
        {
            "content": "The release test project uses Python and TypeScript. " * 150,
            "tags": ["bench"],
        }
    ]
}


_DATE = "2026-11-18T17:43:10.368478+00:00"
_SENTENCES = (
    "The project uses TypeScript for the client and Python for the API.",
    "The API tests run in GitHub Actions before merge.",
    "Use the shared query client in the control plane.",
    "The migration updates the index for the search table.",
    "An empty result should return an empty array.",
    "The deployment docs describe the staging configuration.",
)


def _memory_text(generator: Random) -> str:
    """About 300 characters of ordinary text that differs between memories."""
    sentences: list[str] = []
    while sum(len(sentence) + 1 for sentence in sentences) < 300:
        sentences.append(generator.choice(_SENTENCES))
    return " ".join(sentences)


def _graph(nodes: int, edges_per_node: int = 2) -> dict[str, Any]:
    """A Hindsight 1.3 graph response with `edges_per_node` semantic edges per memory."""
    generator = Random(859)  # noqa: S311 - reproducible identifiers, not secrets
    ids = [str(UUID(int=generator.getrandbits(128), version=4)) for _ in range(nodes)]
    texts = [_memory_text(generator) for _ in ids]
    edges = [
        (source, ids[(index + step) % nodes])
        for index, source in enumerate(ids)
        for step in range(1, edges_per_node + 1)
    ]
    return {
        "nodes": [
            {
                "data": {
                    "id": memory_id,
                    "label": text[:30] + "...",
                    "text": text,
                    "date": _DATE,
                    "context": "Project handoff",
                    "entities": "Project, Router",
                    "color": "#90caf9",
                }
            }
            for memory_id, text in zip(ids, texts, strict=True)
        ],
        "edges": [
            {
                "data": {
                    "id": f"{source}-{target}-semantic",
                    "source": source,
                    "target": target,
                    "linkType": "semantic",
                    "weight": 0.75,
                    "entityName": "",
                    "color": "#ff69b4",
                    "lineStyle": "solid",
                }
            }
            for source, target in edges
        ],
        "table_rows": [
            {
                "id": memory_id,
                "text": text,
                "context": "Project handoff",
                "occurred_start": _DATE,
                "occurred_end": _DATE,
                "mentioned_at": _DATE,
                "date": "2026-11-18 17:43",
                "entities": "Project, Router",
                "document_id": ids[0],
                "chunk_id": f"bank_{ids[0]}_0",
                "fact_type": "world",
                "tags": ["engineering"],
                "created_at": _DATE,
                "proof_count": 1,
            }
            for memory_id, text in zip(ids, texts, strict=True)
        ],
        "total_units": nodes,
        "limit": nodes,
    }


def _scanner_rss_kib() -> int:
    """Return the resident memory of the direct child processes of this process."""
    total = 0
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            fields = stat.read_text().rsplit(")", 1)[1].split()
        except OSError:
            continue
        if int(fields[1]) == os.getpid():
            total += int(fields[21]) * _PAGE_KIB
    return total


async def _measure(
    concurrency: int, scans: int, graph_nodes: int | None, edges_per_node: int
) -> dict[str, float | int]:
    await asyncio.to_thread(scan_executor.start_scan_executor, concurrency)
    upstream = None if graph_nodes is None else _graph(graph_nodes, edges_per_node)
    graph = None if upstream is None else bound_graph_edges(upstream, MAX_GRAPH_EDGES)
    route = facade_route("GET", "graph")
    peak_kib = 0
    latencies: list[float] = []
    slots = asyncio.Semaphore(concurrency)

    async def scan() -> None:
        async with slots:
            started = time.perf_counter()
            if graph is None:
                await scan_executor.scan_request(_BODY, operation="retain")
            else:
                result = await scan_executor.scan_facade_response(
                    graph, profile="graph", max_response_bytes=route.response_limit_bytes
                )
                if not result.safe:
                    raise RuntimeError(f"graph scan failed: {result.findings}")
            latencies.append((time.perf_counter() - started) * 1000)

    async def sample() -> None:
        nonlocal peak_kib
        while True:
            peak_kib = max(peak_kib, _scanner_rss_kib())
            await asyncio.sleep(0.05)

    sampler = asyncio.create_task(sample())
    started = time.perf_counter()
    try:
        await asyncio.gather(*(scan() for _ in range(scans)))
        elapsed = time.perf_counter() - started
    finally:
        sampler.cancel()
        await scan_executor.shutdown_scan_executor_async()
    measured: dict[str, float | int] = {}
    if graph is not None:
        measured = {
            "graph_nodes": len(graph["nodes"]),
            "graph_edges": len(graph["edges"]),
            "upstream_edges": len(upstream["edges"]) if upstream is not None else 0,
            "response_kib": round(len(json.dumps(graph).encode()) / 1024),
        }
    return {
        **measured,
        "concurrency": concurrency,
        "scans": scans,
        "scans_per_second": round(scans / elapsed, 1),
        "latency_ms_p50": round(statistics.median(latencies), 1),
        "latency_ms_p95": round(statistics.quantiles(latencies, n=20)[18], 1),
        "peak_scanner_rss_mib": round(peak_kib / 1024, 1),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--concurrency",
        type=int,
        choices=range(1, scan_executor.MAX_SCAN_CONCURRENCY + 1),
        default=scan_executor.DEFAULT_SCAN_CONCURRENCY,
        metavar=f"1-{scan_executor.MAX_SCAN_CONCURRENCY}",
    )
    parser.add_argument("--scans", type=int, default=200, help="at least 2")
    parser.add_argument("--payload", choices=("retain", "graph"), default="retain")
    parser.add_argument(
        "--graph-nodes",
        type=int,
        choices=range(1, 5001),
        default=MAX_GRAPH_LIMIT,
        metavar="1-5000",
        help=f"graph memories for --payload graph (default {MAX_GRAPH_LIMIT}, the router limit)",
    )
    parser.add_argument(
        "--graph-edges-per-node",
        type=int,
        choices=range(1, 201),
        default=2,
        metavar="1-200",
        help="upstream edges per memory for --payload graph (default 2, a sparse graph)",
    )
    arguments = parser.parse_args()
    if arguments.scans < 2:
        parser.error("--scans must be at least 2")
    graph_nodes = arguments.graph_nodes if arguments.payload == "graph" else None
    measured = _measure(
        arguments.concurrency, arguments.scans, graph_nodes, arguments.graph_edges_per_node
    )
    print(json.dumps(asyncio.run(measured)))


if __name__ == "__main__":
    main()
