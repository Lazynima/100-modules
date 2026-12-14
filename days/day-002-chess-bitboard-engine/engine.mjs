// Zero-Dependency Chess Move Generator, Perft Runner & Negamax Alpha-Beta Engine

export const START_FEN = 'rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1';

const PIECE_VALUES = {
  p: 100, n: 320, b: 330, r: 500, q: 900, k: 20000,
  P: 100, N: 320, B: 330, R: 500, Q: 900, K: 20000
};

const PST_PAWN = [
   0,  0,  0,  0,  0,  0,  0,  0,
  50, 50, 50, 50, 50, 50, 50, 50,
  10, 10, 20, 30, 30, 20, 10, 10,
   5,  5, 10, 25, 25, 10,  5,  5,
   0,  0,  0, 20, 20,  0,  0,  0,
   5, -5,-10,  0,  0,-10, -5,  5,
   5, 10, 10,-20,-20, 10, 10,  5,
   0,  0,  0,  0,  0,  0,  0,  0
];

const PST_KNIGHT = [
  -50,-40,-30,-30,-30,-30,-40,-50,
  -40,-20,  0,  0,  0,  0,-20,-40,
  -30,  0, 10, 15, 15, 10,  0,-30,
  -30,  5, 15, 20, 20, 15,  5,-30,
  -30,  0, 15, 20, 20, 15,  0,-30,
  -30,  5, 10, 15, 15, 10,  5,-30,
  -40,-20,  0,  5,  5,  0,-20,-40,
  -50,-40,-30,-30,-30,-30,-40,-50
];

const PST_BISHOP = [
  -20,-10,-10,-10,-10,-10,-10,-20,
  -10,  0,  0,  0,  0,  0,  0,-10,
  -10,  0,  5, 10, 10,  5,  0,-10,
  -10,  5,  5, 10, 10,  5,  5,-10,
  -10,  0, 10, 10, 10, 10,  0,-10,
  -10, 10, 10, 10, 10, 10, 10,-10,
  -10,  5,  0,  0,  0,  0,  5,-10,
  -20,-10,-10,-10,-10,-10,-10,-20
];

const PST_ROOK = [
   0,  0,  0,  0,  0,  0,  0,  0,
   5, 10, 10, 10, 10, 10, 10,  5,
  -5,  0,  0,  0,  0,  0,  0, -5,
  -5,  0,  0,  0,  0,  0,  0, -5,
  -5,  0,  0,  0,  0,  0,  0, -5,
  -5,  0,  0,  0,  0,  0,  0, -5,
  -5,  0,  0,  0,  0,  0,  0, -5,
   0,  0,  0,  5,  5,  0,  0,  0
];

const PST_QUEEN = [
  -20,-10,-10, -5, -5,-10,-10,-20,
  -10,  0,  0,  0,  0,  0,  0,-10,
  -10,  0,  5,  5,  5,  5,  0,-10,
   -5,  0,  5,  5,  5,  5,  0, -5,
    0,  0,  5,  5,  5,  5,  0, -5,
  -10,  5,  5,  5,  5,  5,  0,-10,
  -10,  0,  5,  0,  0,  0,  0,-10,
  -20,-10,-10, -5, -5,-10,-10,-20
];

const PST_KING = [
  -30,-40,-40,-50,-50,-40,-40,-30,
  -30,-40,-40,-50,-50,-40,-40,-30,
  -30,-40,-40,-50,-50,-40,-40,-30,
  -30,-40,-40,-50,-50,-40,-40,-30,
  -20,-30,-30,-40,-40,-30,-30,-20,
  -10,-20,-20,-20,-20,-20,-20,-10,
   20, 20,  0,  0,  0,  0, 20, 20,
   20, 30, 10,  0,  0, 10, 30, 20
];

const PST_MAP = { p: PST_PAWN, n: PST_KNIGHT, b: PST_BISHOP, r: PST_ROOK, q: PST_QUEEN, k: PST_KING };

const KNIGHT_OFFSETS = [[-2,-1],[-2,1],[-1,-2],[-1,2],[1,-2],[1,2],[2,-1],[2,1]];
const KING_OFFSETS = [[-1,-1],[-1,0],[-1,1],[0,-1],[0,1],[1,-1],[1,0],[1,1]];
const BISHOP_DIRS = [[-1,-1],[-1,1],[1,-1],[1,1]];
const ROOK_DIRS = [[-1,0],[1,0],[0,-1],[0,1]];

export function sqToAlgebraic(sq) {
  const file = String.fromCharCode(97 + (sq & 7));
  const rank = 8 - (sq >> 3);
  return `${file}${rank}`;
}

export function algebraicToSq(alg) {
  if (typeof alg !== 'string' || !/^[a-h][1-8]$/.test(alg)) return -1;
  const file = alg.charCodeAt(0) - 97;
  const rank = 8 - Number(alg[1]);
  return (rank << 3) | file;
}

export function isWhitePiece(p) {
  return p !== null && p >= 'A' && p <= 'Z';
}

export function isBlackPiece(p) {
  return p !== null && p >= 'a' && p <= 'z';
}

export class ChessEngine {
  constructor(fen = START_FEN) {
    this.loadFen(fen);
  }

  loadFen(fen) {
    if (typeof fen !== 'string') throw new Error('Invalid FEN: must be a string');
    const parts = fen.trim().split(/\s+/);
    if (parts.length < 4) throw new Error('Invalid FEN: missing required fields');

    const [placement, turn, castling, ep, halfmove = '0', fullmove = '1'] = parts;
    const ranks = placement.split('/');
    if (ranks.length !== 8) throw new Error('Invalid FEN: must have 8 ranks');

    const board = new Array(64).fill(null);
    let whiteKings = 0;
    let blackKings = 0;

    for (let r = 0; r < 8; r++) {
      let f = 0;
      for (const ch of ranks[r]) {
        if (ch >= '1' && ch <= '8') {
          f += Number(ch);
        } else if ('pnbrqkPNBRQK'.includes(ch)) {
          if (f > 7) throw new Error('Invalid FEN: rank overflow');
          if (ch === 'K') whiteKings++;
          if (ch === 'k') blackKings++;
          board[(r << 3) | f] = ch;
          f++;
        } else {
          throw new Error(`Invalid FEN character: ${ch}`);
        }
      }
      if (f !== 8) throw new Error(`Invalid FEN: rank ${8 - r} does not sum to 8 squares`);
    }

    if (whiteKings !== 1 || blackKings !== 1) {
      throw new Error('Invalid FEN: position must contain exactly one White King and one Black King');
    }
    if (turn !== 'w' && turn !== 'b') {
      throw new Error('Invalid FEN: active color must be w or b');
    }

    let epSq = -1;
    if (ep !== '-') {
      epSq = algebraicToSq(ep);
      if (epSq === -1) throw new Error(`Invalid FEN en-passant square: ${ep}`);
    }

    this.board = board;
    this.turn = turn;
    this.castling = {
      K: castling.includes('K'),
      Q: castling.includes('Q'),
      k: castling.includes('k'),
      q: castling.includes('q')
    };
    this.epSq = epSq;
    this.halfmove = Number(halfmove) || 0;
    this.fullmove = Number(fullmove) || 1;
    this.history = [];
  }

  toFen() {
    let rows = [];
    for (let r = 0; r < 8; r++) {
      let empty = 0;
      let row = '';
      for (let f = 0; f < 8; f++) {
        const p = this.board[(r << 3) | f];
        if (!p) {
          empty++;
        } else {
          if (empty > 0) { row += empty; empty = 0; }
          row += p;
        }
      }
      if (empty > 0) row += empty;
      rows.push(row);
    }
    const cStr =
      (this.castling.K ? 'K' : '') +
      (this.castling.Q ? 'Q' : '') +
      (this.castling.k ? 'k' : '') +
      (this.castling.q ? 'q' : '') || '-';
    const epStr = this.epSq === -1 ? '-' : sqToAlgebraic(this.epSq);
    return `${rows.join('/')} ${this.turn} ${cStr} ${epStr} ${this.halfmove} ${this.fullmove}`;
  }

  findKing(color) {
    const target = color === 'w' ? 'K' : 'k';
    for (let i = 0; i < 64; i++) {
      if (this.board[i] === target) return i;
    }
    return -1;
  }

  isSquareAttacked(sq, byColor) {
    const r = sq >> 3;
    const f = sq & 7;
    const isByWhite = byColor === 'w';

    const pawnDir = isByWhite ? 1 : -1;
    const attackerPawn = isByWhite ? 'P' : 'p';
    const pr = r + pawnDir;
    if (pr >= 0 && pr < 8) {
      if (f - 1 >= 0 && this.board[(pr << 3) | (f - 1)] === attackerPawn) return true;
      if (f + 1 < 8 && this.board[(pr << 3) | (f + 1)] === attackerPawn) return true;
    }

    const attackerKnight = isByWhite ? 'N' : 'n';
    for (const [dr, df] of KNIGHT_OFFSETS) {
      const nr = r + dr, nf = f + df;
      if (nr >= 0 && nr < 8 && nf >= 0 && nf < 8) {
        if (this.board[(nr << 3) | nf] === attackerKnight) return true;
      }
    }

    const attackerKing = isByWhite ? 'K' : 'k';
    for (const [dr, df] of KING_OFFSETS) {
      const nr = r + dr, nf = f + df;
      if (nr >= 0 && nr < 8 && nf >= 0 && nf < 8) {
        if (this.board[(nr << 3) | nf] === attackerKing) return true;
      }
    }

    const attackerBishop = isByWhite ? 'B' : 'b';
    const attackerQueen = isByWhite ? 'Q' : 'q';
    for (const [dr, df] of BISHOP_DIRS) {
      let nr = r + dr, nf = f + df;
      while (nr >= 0 && nr < 8 && nf >= 0 && nf < 8) {
        const p = this.board[(nr << 3) | nf];
        if (p) {
          if (p === attackerBishop || p === attackerQueen) return true;
          break;
        }
        nr += dr;
        nf += df;
      }
    }

    const attackerRook = isByWhite ? 'R' : 'r';
    for (const [dr, df] of ROOK_DIRS) {
      let nr = r + dr, nf = f + df;
      while (nr >= 0 && nr < 8 && nf >= 0 && nf < 8) {
        const p = this.board[(nr << 3) | nf];
        if (p) {
          if (p === attackerRook || p === attackerQueen) return true;
          break;
        }
        nr += dr;
        nf += df;
      }
    }

    return false;
  }

  inCheck(color = this.turn) {
    const kSq = this.findKing(color);
    return this.isSquareAttacked(kSq, color === 'w' ? 'b' : 'w');
  }

  generatePseudoMoves() {
    const moves = [];
    const usWhite = this.turn === 'w';
    const isOurs = usWhite ? isWhitePiece : isBlackPiece;
    const isTheirs = usWhite ? isBlackPiece : isWhitePiece;

    for (let sq = 0; sq < 64; sq++) {
      const piece = this.board[sq];
      if (!isOurs(piece)) continue;

      const r = sq >> 3;
      const f = sq & 7;
      const type = piece.toLowerCase();

      if (type === 'p') {
        const dir = usWhite ? -1 : 1;
        const startRank = usWhite ? 6 : 1;
        const promoRank = usWhite ? 0 : 7;
        const oneStep = ((r + dir) << 3) | f;

        if (r + dir >= 0 && r + dir < 8 && !this.board[oneStep]) {
          if (r + dir === promoRank) {
            for (const pr of ['q', 'r', 'b', 'n']) {
              moves.push({ from: sq, to: oneStep, piece, promotion: usWhite ? pr.toUpperCase() : pr });
            }
          } else {
            moves.push({ from: sq, to: oneStep, piece });
            const twoStep = ((r + dir * 2) << 3) | f;
            if (r === startRank && !this.board[twoStep]) {
              moves.push({ from: sq, to: twoStep, piece, doublePawn: true });
            }
          }
        }

        for (const df of [-1, 1]) {
          const nf = f + df;
          const nr = r + dir;
          if (nf < 0 || nf > 7 || nr < 0 || nr > 7) continue;
          const targetSq = (nr << 3) | nf;
          const targetPiece = this.board[targetSq];
          if (isTheirs(targetPiece)) {
            if (nr === promoRank) {
              for (const pr of ['q', 'r', 'b', 'n']) {
                moves.push({
                  from: sq, to: targetSq, piece, captured: targetPiece,
                  promotion: usWhite ? pr.toUpperCase() : pr
                });
              }
            } else {
              moves.push({ from: sq, to: targetSq, piece, captured: targetPiece });
            }
          } else if (targetSq === this.epSq) {
            moves.push({
              from: sq, to: targetSq, piece,
              captured: usWhite ? 'p' : 'P', enPassant: true
            });
          }
        }
      } else if (type === 'n') {
        for (const [dr, df] of KNIGHT_OFFSETS) {
          const nr = r + dr, nf = f + df;
          if (nr < 0 || nr > 7 || nf < 0 || nf > 7) continue;
          const to = (nr << 3) | nf;
          const target = this.board[to];
          if (!isOurs(target)) moves.push({ from: sq, to, piece, captured: target || undefined });
        }
      } else if (type === 'b' || type === 'r' || type === 'q') {
        const dirs = type === 'b' ? BISHOP_DIRS : type === 'r' ? ROOK_DIRS : [...BISHOP_DIRS, ...ROOK_DIRS];
        for (const [dr, df] of dirs) {
          let nr = r + dr, nf = f + df;
          while (nr >= 0 && nr < 8 && nf >= 0 && nf < 8) {
            const to = (nr << 3) | nf;
            const target = this.board[to];
            if (!target) {
              moves.push({ from: sq, to, piece });
            } else {
              if (isTheirs(target)) moves.push({ from: sq, to, piece, captured: target });
              break;
            }
            nr += dr;
            nf += df;
          }
        }
      } else if (type === 'k') {
        for (const [dr, df] of KING_OFFSETS) {
          const nr = r + dr, nf = f + df;
          if (nr < 0 || nr > 7 || nf < 0 || nf > 7) continue;
          const to = (nr << 3) | nf;
          const target = this.board[to];
          if (!isOurs(target)) moves.push({ from: sq, to, piece, captured: target || undefined });
        }

        const opp = usWhite ? 'b' : 'w';
        if (usWhite && sq === 60 && !this.isSquareAttacked(60, opp)) {
          if (this.castling.K && !this.board[61] && !this.board[62] && this.board[63] === 'R' &&
              !this.isSquareAttacked(61, opp) && !this.isSquareAttacked(62, opp)) {
            moves.push({ from: 60, to: 62, piece: 'K', castling: 'K' });
          }
          if (this.castling.Q && !this.board[59] && !this.board[58] && !this.board[57] && this.board[56] === 'R' &&
              !this.isSquareAttacked(59, opp) && !this.isSquareAttacked(58, opp)) {
            moves.push({ from: 60, to: 58, piece: 'K', castling: 'Q' });
          }
        } else if (!usWhite && sq === 4 && !this.isSquareAttacked(4, opp)) {
          if (this.castling.k && !this.board[5] && !this.board[6] && this.board[7] === 'r' &&
              !this.isSquareAttacked(5, opp) && !this.isSquareAttacked(6, opp)) {
            moves.push({ from: 4, to: 6, piece: 'k', castling: 'k' });
          }
          if (this.castling.q && !this.board[3] && !this.board[2] && !this.board[1] && this.board[0] === 'r' &&
              !this.isSquareAttacked(3, opp) && !this.isSquareAttacked(2, opp)) {
            moves.push({ from: 4, to: 2, piece: 'k', castling: 'q' });
          }
        }
      }
    }

    return moves;
  }

  makeMove(move) {
    const state = {
      move,
      castling: { ...this.castling },
      epSq: this.epSq,
      halfmove: this.halfmove,
      fullmove: this.fullmove,
      capturedPiece: this.board[move.to]
    };

    const { from, to, piece, promotion, enPassant, doublePawn, castling } = move;
    this.board[from] = null;
    this.board[to] = promotion || piece;

    if (enPassant) {
      const capSq = this.turn === 'w' ? to + 8 : to - 8;
      state.epCapturedSq = capSq;
      state.epCapturedPiece = this.board[capSq];
      this.board[capSq] = null;
    }

    if (castling === 'K') { this.board[63] = null; this.board[61] = 'R'; }
    if (castling === 'Q') { this.board[56] = null; this.board[59] = 'R'; }
    if (castling === 'k') { this.board[7] = null; this.board[5] = 'r'; }
    if (castling === 'q') { this.board[0] = null; this.board[3] = 'r'; }

    if (piece === 'K') { this.castling.K = false; this.castling.Q = false; }
    if (piece === 'k') { this.castling.k = false; this.castling.q = false; }
    if (from === 63 || to === 63) this.castling.K = false;
    if (from === 56 || to === 56) this.castling.Q = false;
    if (from === 7 || to === 7) this.castling.k = false;
    if (from === 0 || to === 0) this.castling.q = false;

    this.epSq = doublePawn ? (this.turn === 'w' ? from - 8 : from + 8) : -1;
    this.halfmove = (piece.toLowerCase() === 'p' || move.captured) ? 0 : this.halfmove + 1;
    if (this.turn === 'b') this.fullmove++;

    this.turn = this.turn === 'w' ? 'b' : 'w';
    this.history.push(state);
    return state;
  }

  undoMove() {
    const state = this.history.pop();
    if (!state) return null;

    this.turn = this.turn === 'w' ? 'b' : 'w';
    const { move, castling, epSq, halfmove, fullmove, capturedPiece, epCapturedSq, epCapturedPiece } = state;

    this.castling = castling;
    this.epSq = epSq;
    this.halfmove = halfmove;
    this.fullmove = fullmove;

    this.board[move.from] = move.piece;
    this.board[move.to] = capturedPiece;

    if (move.enPassant) {
      this.board[epCapturedSq] = epCapturedPiece;
    }
    if (move.castling === 'K') { this.board[61] = null; this.board[63] = 'R'; }
    if (move.castling === 'Q') { this.board[59] = null; this.board[56] = 'R'; }
    if (move.castling === 'k') { this.board[5] = null; this.board[7] = 'r'; }
    if (move.castling === 'q') { this.board[3] = null; this.board[0] = 'r'; }

    return move;
  }

  generateLegalMoves() {
    const pseudo = this.generatePseudoMoves();
    const legal = [];
    const moverColor = this.turn;

    for (const m of pseudo) {
      this.makeMove(m);
      if (!this.inCheck(moverColor)) {
        legal.push(m);
      }
      this.undoMove();
    }
    return legal;
  }

  moveToUci(move) {
    return `${sqToAlgebraic(move.from)}${sqToAlgebraic(move.to)}${move.promotion ? move.promotion.toLowerCase() : ''}`;
  }

  playUci(uci) {
    const legal = this.generateLegalMoves();
    const match = legal.find(m => this.moveToUci(m) === uci.toLowerCase());
    if (!match) return null;
    this.makeMove(match);
    return match;
  }

  getGameStatus() {
    const legal = this.generateLegalMoves();
    const check = this.inCheck(this.turn);
    if (legal.length === 0) {
      return check
        ? { over: true, reason: 'checkmate', winner: this.turn === 'w' ? 'Black' : 'White' }
        : { over: true, reason: 'stalemate', winner: null };
    }
    if (this.halfmove >= 100) {
      return { over: true, reason: '50-move rule', winner: null };
    }
    return { over: false, inCheck: check, legalCount: legal.length };
  }

  perft(depth) {
    if (depth === 0) return 1;
    const moves = this.generateLegalMoves();
    if (depth === 1) return moves.length;
    let nodes = 0;
    for (const m of moves) {
      this.makeMove(m);
      nodes += this.perft(depth - 1);
      this.undoMove();
    }
    return nodes;
  }

  evaluate() {
    let score = 0;
    for (let sq = 0; sq < 64; sq++) {
      const p = this.board[sq];
      if (!p) continue;
      const white = isWhitePiece(p);
      const type = p.toLowerCase();
      const pstIdx = white ? sq : ((7 - (sq >> 3)) << 3) | (sq & 7);
      const val = PIECE_VALUES[p] + (PST_MAP[type]?.[pstIdx] || 0);
      score += white ? val : -val;
    }
    return this.turn === 'w' ? score : -score;
  }

  searchBestMove(maxDepth = 3) {
    const start = performance.now();
    let nodes = 0;

    const orderMoves = (moves) =>
      moves.sort((a, b) => {
        const scoreA = (a.captured ? 10 * PIECE_VALUES[a.captured] - PIECE_VALUES[a.piece] : 0) + (a.promotion ? 800 : 0);
        const scoreB = (b.captured ? 10 * PIECE_VALUES[b.captured] - PIECE_VALUES[b.piece] : 0) + (b.promotion ? 800 : 0);
        return scoreB - scoreA;
      });

    const quiesce = (alpha, beta) => {
      nodes++;
      const standPat = this.evaluate();
      if (standPat >= beta) return beta;
      if (standPat > alpha) alpha = standPat;

      const captures = orderMoves(this.generateLegalMoves().filter(m => m.captured || m.promotion));
      for (const m of captures) {
        this.makeMove(m);
        const score = -quiesce(-beta, -alpha);
        this.undoMove();
        if (score >= beta) return beta;
        if (score > alpha) alpha = score;
      }
      return alpha;
    };

    const negamax = (depth, alpha, beta, ply) => {
      nodes++;
      if (depth === 0) return quiesce(alpha, beta);

      const moves = orderMoves(this.generateLegalMoves());
      if (moves.length === 0) {
        return this.inCheck(this.turn) ? -100000 + ply : 0;
      }

      let best = -Infinity;
      for (const m of moves) {
        this.makeMove(m);
        const score = -negamax(depth - 1, -beta, -alpha, ply + 1);
        this.undoMove();
        if (score > best) best = score;
        if (score > alpha) alpha = score;
        if (alpha >= beta) break;
      }
      return best;
    };

    const rootMoves = orderMoves(this.generateLegalMoves());
    let bestMove = rootMoves[0] || null;
    let bestScore = -Infinity;

    for (const m of rootMoves) {
      this.makeMove(m);
      const score = -negamax(maxDepth - 1, -Infinity, Infinity, 1);
      this.undoMove();
      if (score > bestScore) {
        bestScore = score;
        bestMove = m;
      }
    }

    const elapsedMs = Math.max(1, Math.round(performance.now() - start));
    return {
      move: bestMove,
      uci: bestMove ? this.moveToUci(bestMove) : null,
      evalCp: this.turn === 'w' ? bestScore : -bestScore,
      nodes,
      elapsedMs,
      nps: Math.round((nodes / elapsedMs) * 1000)
    };
  }
}
