import { ChessEngine, START_FEN, isWhitePiece, isBlackPiece } from './engine.mjs';

const GLYPHS = {
  K: '♔', Q: '♕', R: '♖', B: '♗', N: '♘', P: '♙',
  k: '♚', q: '♛', r: '♜', b: '♝', n: '♞', p: '♟'
};

const engine = new ChessEngine(START_FEN);
let selectedSq = -1;
let legalTargets = [];
let lastMove = null;
const playedUci = [];

const boardEl = document.getElementById('board');
const statusEl = document.getElementById('status');
const telemetryEl = document.getElementById('telemetry');
const moveLogEl = document.getElementById('moveLog');
const fenInputEl = document.getElementById('fenInput');
const depthSelectEl = document.getElementById('depthSelect');

function render() {
  boardEl.innerHTML = '';
  fenInputEl.value = engine.toFen();

  for (let sq = 0; sq < 64; sq++) {
    const r = sq >> 3;
    const f = sq & 7;
    const sqEl = document.createElement('div');
    sqEl.className = `sq ${(r + f) % 2 === 0 ? 'light' : 'dark'}`;
    if (sq === selectedSq) sqEl.classList.add('selected');
    if (lastMove && (sq === lastMove.from || sq === lastMove.to)) sqEl.classList.add('last');
    if (legalTargets.some(m => m.to === sq)) sqEl.classList.add('legal');

    const piece = engine.board[sq];
    if (piece) sqEl.textContent = GLYPHS[piece];
    sqEl.addEventListener('click', () => handleSquareClick(sq));
    boardEl.appendChild(sqEl);
  }

  const st = engine.getGameStatus();
  if (st.over) {
    statusEl.textContent = st.winner ? `Game Over — ${st.reason} (${st.winner} wins)` : `Draw — ${st.reason}`;
  } else {
    statusEl.textContent = `${engine.turn === 'w' ? 'White' : 'Black'} to move${st.inCheck ? ' · CHECK!' : ''}`;
  }
  moveLogEl.textContent = `Moves (${playedUci.length}): ${playedUci.join(' ') || '—'}`;
}

function handleSquareClick(sq) {
  const chosenMove = legalTargets.find(m => m.to === sq);
  if (chosenMove) {
    const promoMove = chosenMove.promotion
      ? legalTargets.find(m => m.to === sq && m.promotion.toLowerCase() === 'q')
      : chosenMove;
    engine.makeMove(promoMove);
    lastMove = promoMove;
    playedUci.push(engine.moveToUci(promoMove));
    selectedSq = -1;
    legalTargets = [];
    render();
    if (!engine.getGameStatus().over) {
      setTimeout(runAiReply, 40);
    }
    return;
  }

  const p = engine.board[sq];
  const isTurnPiece = engine.turn === 'w' ? isWhitePiece(p) : isBlackPiece(p);
  if (isTurnPiece) {
    selectedSq = sq;
    legalTargets = engine.generateLegalMoves().filter(m => m.from === sq);
  } else {
    selectedSq = -1;
    legalTargets = [];
  }
  render();
}

function runAiReply() {
  const depth = Number(depthSelectEl.value) || 3;
  const res = engine.searchBestMove(depth);
  if (res.move) {
    engine.makeMove(res.move);
    lastMove = res.move;
    playedUci.push(res.uci);
    telemetryEl.textContent =
      `AI Move: ${res.uci} | Eval: ${(res.evalCp / 100).toFixed(2)} | Depth: ${depth} | Nodes: ${res.nodes.toLocaleString()} (${res.nps.toLocaleString()} nps, ${res.elapsedMs}ms)`;
    render();
  }
}

document.getElementById('btnReset').addEventListener('click', () => {
  engine.loadFen(START_FEN);
  selectedSq = -1;
  legalTargets = [];
  lastMove = null;
  playedUci.length = 0;
  telemetryEl.textContent = 'Board reset to starting position.';
  render();
});

document.getElementById('btnUndo').addEventListener('click', () => {
  engine.undoMove();
  playedUci.pop();
  selectedSq = -1;
  legalTargets = [];
  lastMove = engine.history.at(-1)?.move || null;
  render();
});

document.getElementById('btnAiMove').addEventListener('click', runAiReply);

document.getElementById('btnLoadFen').addEventListener('click', () => {
  try {
    engine.loadFen(fenInputEl.value);
    selectedSq = -1;
    legalTargets = [];
    lastMove = null;
    playedUci.length = 0;
    telemetryEl.textContent = 'Custom FEN loaded successfully.';
    render();
  } catch (err) {
    telemetryEl.textContent = `Error: ${err.message}`;
  }
});

document.getElementById('btnPerft3').addEventListener('click', () => {
  const t0 = performance.now();
  const nodes = engine.perft(3);
  const ms = Math.max(1, Math.round(performance.now() - t0));
  telemetryEl.textContent = `Perft(3) = ${nodes.toLocaleString()} nodes in ${ms}ms`;
});

document.getElementById('btnPerft4').addEventListener('click', () => {
  const t0 = performance.now();
  const nodes = engine.perft(4);
  const ms = Math.max(1, Math.round(performance.now() - t0));
  telemetryEl.textContent = `Perft(4) = ${nodes.toLocaleString()} nodes in ${ms}ms`;
});

render();
