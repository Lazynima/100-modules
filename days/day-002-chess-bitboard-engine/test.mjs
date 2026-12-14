import assert from 'node:assert/strict';
import { ChessEngine, START_FEN } from './engine.mjs';

let passed = 0;
function test(name, fn) {
  fn();
  passed++;
  console.log(`PASS [${passed}/10]: ${name}`);
}

test('1. Starting position Perft(1) === 20', () => {
  const e = new ChessEngine(START_FEN);
  assert.equal(e.perft(1), 20);
});

test('2. Starting position Perft(2) === 400', () => {
  const e = new ChessEngine(START_FEN);
  assert.equal(e.perft(2), 400);
});

test('3. Starting position Perft(3) === 8902', () => {
  const e = new ChessEngine(START_FEN);
  assert.equal(e.perft(3), 8902);
});

test('4. Kiwipete complex castling & capture position Perft(2) === 2039', () => {
  const kiwipete = 'r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1';
  const e = new ChessEngine(kiwipete);
  assert.equal(e.perft(2), 2039);
});

test('5. En passant capture & make/undo state restoration', () => {
  const fen = 'rnbqkbnr/ppp1pppp/8/3pP3/8/8/PPPP1PPP/RNBQKBNR w KQkq d6 0 3';
  const e = new ChessEngine(fen);
  const moved = e.playUci('e5d6');
  assert.ok(moved && moved.enPassant);
  assert.equal(e.board[27], null);
  e.undoMove();
  assert.equal(e.toFen(), fen);
});

test('6. Pinned piece cannot expose own King to check', () => {
  const pinFen = '4r1k1/8/8/8/8/8/4R3/4K3 w - - 0 1';
  const e = new ChessEngine(pinFen);
  const legal = e.generateLegalMoves().map(m => e.moveToUci(m));
  assert.ok(!legal.includes('e2d2'));
  assert.ok(legal.includes('e2e8'));
});

test('7. Pawn promotion generates all 4 promotion pieces (Q/R/B/N)', () => {
  const promoFen = '8/P6k/8/8/8/8/8/4K3 w - - 0 1';
  const e = new ChessEngine(promoFen);
  const promos = e.generateLegalMoves().filter(m => m.from === 8).map(m => e.moveToUci(m));
  assert.deepEqual(promos.sort(), ['a7a8b', 'a7a8n', 'a7a8q', 'a7a8r']);
});

test('8. Fool’s Mate checkmate detection', () => {
  const e = new ChessEngine(START_FEN);
  e.playUci('f2f3');
  e.playUci('e7e5');
  e.playUci('g2g4');
  e.playUci('d8h4');
  const st = e.getGameStatus();
  assert.equal(st.over, true);
  assert.equal(st.reason, 'checkmate');
  assert.equal(st.winner, 'Black');
});

test('9. Security/Input Hardening: malformed FEN throws cleanly', () => {
  const e = new ChessEngine(START_FEN);
  assert.throws(() => e.loadFen('invalid_fen_string'), /Invalid FEN/);
  assert.throws(() => e.loadFen('8/8/8/8/8/8/8/8 w - - 0 1'), /King/);
});

test('10. Negamax Alpha-Beta engine finds forced mate-in-1', () => {
  const mateInOne = '6k1/5ppp/8/8/8/8/8/R3K3 w - - 0 1';
  const e = new ChessEngine(mateInOne);
  const res = e.searchBestMove(2);
  assert.equal(res.uci, 'a1a8');
});

console.log(`\nALL ${passed} TESTS PASSED SUCCESSFULLY.`);
