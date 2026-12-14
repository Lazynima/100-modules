# Day 002 — Zero-Dependency Chess Engine & Perft Sandbox

A pure-ESM legal chess move generator, Perft benchmark suite, Negamax Alpha-Beta + Quiescence search engine, and dark-mode interactive browser board built with zero external dependencies.

## Features
- **Full Chess Rules:** Legal move filtering for pins, checks, double checks, castling rights, en passant, 4-piece promotions, and 50-move draw detection.
- **Verified Perft Benchmarks:** Passes standard starting position Perft(1-3) (20, 400, 8,902) and Kiwipete castling/capture stress tests (2,039 at depth 2).
- **Negamax + Alpha-Beta + Quiescence Search:** MVV-LVA move ordering, Piece-Square Table positional evaluation, and node/sec telemetry.

## Run & Verify
`ash
# Run the 10-test verification suite
node days/day-002-chess-bitboard-engine/test.mjs

# Serve the interactive web UI locally
npx serve days/day-002-chess-bitboard-engine
`
