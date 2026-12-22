use std::collections::HashMap;
use std::num::NonZeroU64;
use std::str::FromStr;

use bigdecimal::num_bigint::BigInt;
use bigdecimal::{BigDecimal, Context, One, RoundingMode, Signed, ToPrimitive, Zero};
use lexopt::prelude::*;
use nanocell_vfs::{join_path, normalize_path};

use crate::builtins::lexopt_val_str;
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

// ==================== `bigdecimal`-backed POSIX `bc` arithmetic ====================

fn bc_scale(d: &BigDecimal) -> i64 {
    d.fractional_digit_count().max(0)
}

fn bc_trunc(d: &BigDecimal, scale: i64) -> BigDecimal {
    d.with_scale_round(scale.max(0), RoundingMode::Down)
}

fn bc_context(extra_digits: u64) -> Context {
    let prec = NonZeroU64::new(extra_digits.max(32)).unwrap();
    Context::new(prec, RoundingMode::Down)
}

fn bc_div(a: &BigDecimal, b: &BigDecimal, scale: i64) -> Result<BigDecimal, String> {
    if b.is_zero() {
        return Err("Divide by zero".to_string());
    }
    let scale = scale.max(0);
    let (a_int, a_exp) = a.as_bigint_and_exponent();
    let (b_int, b_exp) = b.as_bigint_and_exponent();
    let shift = scale - a_exp + b_exp;
    let q_int = if shift >= 0 {
        let pow10 = BigInt::from(10u32).pow(shift as u32);
        (a_int * pow10) / b_int
    } else {
        let pow10 = BigInt::from(10u32).pow((-shift) as u32);
        a_int / (b_int * pow10)
    };
    Ok(BigDecimal::from_bigint(q_int, scale))
}

fn bc_mul(a: &BigDecimal, b: &BigDecimal, scale: i64) -> BigDecimal {
    let sa = bc_scale(a);
    let sb = bc_scale(b);
    let target = (sa + sb).min(scale.max(sa).max(sb));
    bc_trunc(&(a * b), target)
}

fn bc_rem(a: &BigDecimal, b: &BigDecimal, scale: i64) -> Result<BigDecimal, String> {
    let q = bc_div(a, b, scale)?;
    let rem_scale = (scale + bc_scale(b)).max(bc_scale(a));
    Ok(bc_trunc(&(a - &(q * b)), rem_scale))
}

fn bc_pow(a: &BigDecimal, exp: i64, scale: i64) -> Result<BigDecimal, String> {
    if exp == 0 {
        return Ok(BigDecimal::one());
    }
    if exp < 0 {
        let pos = bc_pow(a, -exp, scale.max(bc_scale(a)))?;
        return bc_div(&BigDecimal::one(), &pos, scale);
    }
    let target_scale = (bc_scale(a) * exp).min(scale.max(bc_scale(a)));
    let mut base = a.clone();
    let mut acc = BigDecimal::one();
    let mut e = exp as u64;
    let work_scale = target_scale + 8;
    while e > 0 {
        if (e & 1) == 1 {
            acc = bc_trunc(&(acc * &base), work_scale);
        }
        e >>= 1;
        if e > 0 {
            base = bc_trunc(&(&base * &base), work_scale);
        }
    }
    Ok(bc_trunc(&acc, target_scale))
}

fn bc_sqrt(a: &BigDecimal, scale: i64) -> Result<BigDecimal, String> {
    if a.is_negative() {
        return Err("Square root of a negative number".to_string());
    }
    let out_scale = scale.max(bc_scale(a));
    let prec = (a.digits() + out_scale as u64 + 16).max(64);
    let root = a
        .sqrt_with_context(&bc_context(prec))
        .ok_or_else(|| "Square root of a negative number".to_string())?;
    Ok(bc_trunc(&root, out_scale))
}

fn parse_bc_literal(raw: &str, ibase: u32) -> Result<BigDecimal, String> {
    if ibase == 10 {
        let norm = if raw.starts_with('.') {
            format!("0{raw}")
        } else {
            raw.to_string()
        };
        return BigDecimal::from_str(&norm).map_err(|e| format!("invalid number '{raw}': {e}"));
    }
    let (int_part, frac_part) = match raw.split_once('.') {
        Some((i, f)) => (i, f),
        None => (raw, ""),
    };
    let parse_digits = |s: &str| -> Result<BigInt, String> {
        let mut acc = BigInt::zero();
        let base = BigInt::from(ibase);
        for ch in s.chars() {
            let d = ch
                .to_digit(16)
                .ok_or_else(|| format!("invalid digit '{ch}' in '{raw}'"))?;
            let clamped = d.min(ibase.saturating_sub(1));
            acc = acc * &base + BigInt::from(clamped);
        }
        Ok(acc)
    };
    let int_val = BigDecimal::from(parse_digits(int_part)?);
    if frac_part.is_empty() {
        return Ok(int_val);
    }
    let frac_num = BigDecimal::from(parse_digits(frac_part)?);
    let denom = BigDecimal::from(BigInt::from(ibase).pow(frac_part.len() as u32));
    let frac_val = bc_div(&frac_num, &denom, frac_part.len() as i64)?;
    Ok(int_val + frac_val)
}

fn format_bc_number(d: &BigDecimal, obase: u32) -> String {
    if obase == 10 {
        let s = d.to_plain_string();
        if let Some(rest) = s.strip_prefix("0.") {
            return format!(".{rest}");
        }
        if let Some(rest) = s.strip_prefix("-0.") {
            return format!("-.{rest}");
        }
        return s;
    }
    let neg = d.is_negative();
    let abs = d.abs();
    let int_part = abs.with_scale_round(0, RoundingMode::Down);
    let (bigint, _) = int_part.into_bigint_and_exponent();
    let int_str = if (2..=36).contains(&obase) {
        bigint.to_str_radix(obase).to_ascii_uppercase()
    } else {
        // POSIX bc formats bases > 16 as space-separated zero-padded decimal digits
        let base_bi = BigInt::from(obase);
        let width = (obase - 1).to_string().len();
        let mut n = bigint;
        let mut chunks = Vec::new();
        if n.is_zero() {
            chunks.push(format!("{:0width$}", 0));
        } else {
            while n > BigInt::zero() {
                let rem = (&n % &base_bi).to_u32().unwrap_or(0);
                chunks.push(format!("{rem:0width$}"));
                n /= &base_bi;
            }
            chunks.reverse();
        }
        chunks.join(" ")
    };
    if neg {
        format!("-{int_str}")
    } else {
        int_str
    }
}

fn bc_length(d: &BigDecimal) -> i64 {
    if d.is_zero() {
        return bc_scale(d).max(1);
    }
    let digits = d.digits() as i64;
    digits.max(bc_scale(d)).max(1)
}

// ==================== POSIX `bc` mathlib (-l) over `BigDecimal` ====================

fn bc_exp(x: &BigDecimal, scale: i64) -> Result<BigDecimal, String> {
    let work = scale + 10;
    let mut halves = 0u32;
    let mut reduced = x.clone();
    let half = BigDecimal::from_str("0.5").unwrap();
    let two = BigDecimal::from(2);
    while reduced.abs() > half {
        reduced = bc_div(&reduced, &two, work)?;
        halves += 1;
    }
    let mut sum = BigDecimal::one();
    let mut term = BigDecimal::one();
    for k in 1..=200i64 {
        term = bc_div(&(&term * &reduced), &BigDecimal::from(k), work)?;
        if term.is_zero() {
            break;
        }
        sum = bc_trunc(&(sum + &term), work);
    }
    for _ in 0..halves {
        sum = bc_trunc(&(&sum * &sum), work);
    }
    Ok(bc_trunc(&sum, scale))
}

fn bc_ln(x: &BigDecimal, scale: i64) -> Result<BigDecimal, String> {
    if !x.is_positive() {
        return Err("ln: domain error".to_string());
    }
    let work = scale + 10;
    let mut m = x.clone();
    let mut roots = 0u32;
    let hi = BigDecimal::from_str("1.5").unwrap();
    let lo = BigDecimal::from_str("0.5").unwrap();
    while m > hi || m < lo {
        m = bc_sqrt(&m, work)?;
        roots += 1;
    }
    let one = BigDecimal::one();
    let two = BigDecimal::from(2);
    let t = bc_div(&(&m - &one), &(&m + &one), work)?;
    let t2 = bc_trunc(&(&t * &t), work);
    let mut power = t;
    let mut sum = BigDecimal::zero();
    for k in 0..200i64 {
        let term = bc_div(&power, &BigDecimal::from(2 * k + 1), work)?;
        if term.is_zero() {
            break;
        }
        sum = bc_trunc(&(sum + term), work);
        power = bc_trunc(&(power * &t2), work);
    }
    sum = bc_trunc(&(sum * &two), work);
    for _ in 0..roots {
        sum = bc_trunc(&(sum * &two), work);
    }
    Ok(bc_trunc(&sum, scale))
}

fn bc_atan(x: &BigDecimal, scale: i64) -> Result<BigDecimal, String> {
    let work = scale + 10;
    let one = BigDecimal::one();
    let mut reduced = x.clone();
    let mut halves = 0u32;
    let limit = BigDecimal::from_str("0.25").unwrap();
    while reduced.abs() > limit {
        let sq = bc_trunc(&(&reduced * &reduced), work);
        let root = bc_sqrt(&(&one + sq), work)?;
        reduced = bc_div(&reduced, &(&one + root), work)?;
        halves += 1;
    }
    let x2 = bc_trunc(&(&reduced * &reduced), work);
    let mut power = reduced;
    let mut sum = BigDecimal::zero();
    for k in 0..200i64 {
        let term = bc_div(&power, &BigDecimal::from(2 * k + 1), work)?;
        if term.is_zero() {
            break;
        }
        sum = if k % 2 == 0 {
            bc_trunc(&(sum + term), work)
        } else {
            bc_trunc(&(sum - term), work)
        };
        power = bc_trunc(&(power * &x2), work);
    }
    let two = BigDecimal::from(2);
    for _ in 0..halves {
        sum = bc_trunc(&(sum * &two), work);
    }
    Ok(bc_trunc(&sum, scale))
}

fn bc_sin_cos(x: &BigDecimal, scale: i64, is_cos: bool) -> Result<BigDecimal, String> {
    let work = scale + 10;
    let pi = bc_trunc(&(bc_atan(&BigDecimal::one(), work)? * BigDecimal::from(4)), work);
    let two_pi = bc_trunc(&(&pi * BigDecimal::from(2)), work);
    let k = bc_div(x, &two_pi, 0)?;
    let r = bc_trunc(&(x - &(k * two_pi)), work);
    let r2 = bc_trunc(&(&r * &r), work);

    let (mut term, mut sum, mut start_n) = if is_cos {
        (BigDecimal::one(), BigDecimal::one(), 2i64)
    } else {
        (r.clone(), r, 3i64)
    };
    let mut neg = true;
    for _ in 0..150 {
        let denom = BigDecimal::from((start_n - 1) * start_n);
        term = bc_div(&(&term * &r2), &denom, work)?;
        if term.is_zero() {
            break;
        }
        sum = if neg {
            bc_trunc(&(sum - &term), work)
        } else {
            bc_trunc(&(sum + &term), work)
        };
        neg = !neg;
        start_n += 2;
    }
    Ok(bc_trunc(&sum, scale))
}

// ==================== Lexer & Recursive-Descent Evaluator ====================

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Num(String),
    Str(String),
    Ident(String),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    PlusPlus,
    MinusMinus,
    Assign,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    CaretEq,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Not,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Newline,
    If,
    Else,
    While,
    For,
    Break,
    Continue,
    Quit,
    Print,
    Eof,
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let mut toks = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == ' ' || ch == '\t' || ch == '\r' {
            i += 1;
            continue;
        }
        if ch == '\\' && i + 1 < chars.len() && chars[i + 1] == '\n' {
            i += 2;
            continue;
        }
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if ch == '\n' {
            toks.push(Tok::Newline);
            i += 1;
            continue;
        }
        if ch == '"' {
            i += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    match chars[i] {
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => s.push('\r'),
                        other => s.push(other),
                    }
                } else {
                    s.push(chars[i]);
                }
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
            toks.push(Tok::Str(s));
            continue;
        }
        if ch.is_ascii_digit()
            || (ch == '.' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())
            || matches!(ch, 'A'..='F')
        {
            let mut s = String::new();
            let mut seen_dot = false;
            while i < chars.len() {
                let c = chars[i];
                if c.is_ascii_digit() || matches!(c, 'A'..='F') {
                    s.push(c);
                    i += 1;
                } else if c == '.' && !seen_dot {
                    seen_dot = true;
                    s.push(c);
                    i += 1;
                } else {
                    break;
                }
            }
            toks.push(Tok::Num(s));
            continue;
        }
        if ch.is_ascii_lowercase() || ch == '_' {
            let mut id = String::new();
            while i < chars.len()
                && (chars[i].is_ascii_lowercase() || chars[i].is_ascii_digit() || chars[i] == '_')
            {
                id.push(chars[i]);
                i += 1;
            }
            toks.push(match id.as_str() {
                "if" => Tok::If,
                "else" => Tok::Else,
                "while" => Tok::While,
                "for" => Tok::For,
                "break" => Tok::Break,
                "continue" => Tok::Continue,
                "quit" | "halt" => Tok::Quit,
                "print" => Tok::Print,
                _ => Tok::Ident(id),
            });
            continue;
        }
        let next = chars.get(i + 1).copied();
        let tok = match (ch, next) {
            ('+', Some('+')) => { i += 2; Tok::PlusPlus }
            ('-', Some('-')) => { i += 2; Tok::MinusMinus }
            ('+', Some('=')) => { i += 2; Tok::PlusEq }
            ('-', Some('=')) => { i += 2; Tok::MinusEq }
            ('*', Some('=')) => { i += 2; Tok::StarEq }
            ('/', Some('=')) => { i += 2; Tok::SlashEq }
            ('%', Some('=')) => { i += 2; Tok::PercentEq }
            ('^', Some('=')) => { i += 2; Tok::CaretEq }
            ('=', Some('=')) => { i += 2; Tok::Eq }
            ('!', Some('=')) => { i += 2; Tok::Ne }
            ('<', Some('=')) => { i += 2; Tok::Le }
            ('>', Some('=')) => { i += 2; Tok::Ge }
            ('&', Some('&')) => { i += 2; Tok::And }
            ('|', Some('|')) => { i += 2; Tok::Or }
            ('+', _) => { i += 1; Tok::Plus }
            ('-', _) => { i += 1; Tok::Minus }
            ('*', _) => { i += 1; Tok::Star }
            ('/', _) => { i += 1; Tok::Slash }
            ('%', _) => { i += 1; Tok::Percent }
            ('^', _) => { i += 1; Tok::Caret }
            ('=', _) => { i += 1; Tok::Assign }
            ('<', _) => { i += 1; Tok::Lt }
            ('>', _) => { i += 1; Tok::Gt }
            ('!', _) => { i += 1; Tok::Not }
            ('(', _) => { i += 1; Tok::LParen }
            (')', _) => { i += 1; Tok::RParen }
            ('{', _) => { i += 1; Tok::LBrace }
            ('}', _) => { i += 1; Tok::RBrace }
            ('[', _) => { i += 1; Tok::LBracket }
            (']', _) => { i += 1; Tok::RBracket }
            (',', _) => { i += 1; Tok::Comma }
            (';', _) => { i += 1; Tok::Semi }
            _ => return Err(format!("unexpected character '{ch}'")),
        };
        toks.push(tok);
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Normal,
    Break,
    Continue,
    Quit,
}

struct BcEval {
    toks: Vec<Tok>,
    pos: usize,
    vars: HashMap<String, BigDecimal>,
    arrays: HashMap<(String, i64), BigDecimal>,
    scale: i64,
    ibase: u32,
    obase: u32,
    last: BigDecimal,
    mathlib: bool,
    out: String,
    steps: usize,
}

impl BcEval {
    fn new(toks: Vec<Tok>, mathlib: bool) -> Self {
        Self {
            toks,
            pos: 0,
            vars: HashMap::new(),
            arrays: HashMap::new(),
            scale: if mathlib { 20 } else { 0 },
            ibase: 10,
            obase: 10,
            last: BigDecimal::zero(),
            mathlib,
            out: String::new(),
            steps: 0,
        }
    }

    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn skip_seps(&mut self) {
        while matches!(self.peek(), Tok::Newline | Tok::Semi) {
            self.bump();
        }
    }

    fn expect(&mut self, expected: &Tok) -> Result<(), String> {
        if self.peek() == expected {
            self.bump();
            Ok(())
        } else {
            Err(format!("expected {expected:?}, got {:?}", self.peek()))
        }
    }

    fn tick(&mut self) -> Result<(), String> {
        self.steps += 1;
        if self.steps > 1_000_000 {
            return Err("execution step limit exceeded".to_string());
        }
        Ok(())
    }

    fn get_var(&self, name: &str) -> BigDecimal {
        match name {
            "scale" => BigDecimal::from(self.scale),
            "ibase" => BigDecimal::from(self.ibase),
            "obase" => BigDecimal::from(self.obase),
            "last" => self.last.clone(),
            _ => self.vars.get(name).cloned().unwrap_or_else(BigDecimal::zero),
        }
    }

    fn set_var(&mut self, name: &str, val: BigDecimal) {
        let i = val.with_scale_round(0, RoundingMode::Down).to_i64().unwrap_or(0);
        match name {
            "scale" => self.scale = i.clamp(0, 1000),
            "ibase" => self.ibase = i.clamp(2, 16) as u32,
            "obase" => self.obase = i.clamp(2, 1000) as u32,
            "last" => self.last = val,
            _ => {
                self.vars.insert(name.to_string(), val);
            }
        }
    }

    fn run(&mut self) -> Result<(), String> {
        loop {
            self.skip_seps();
            if *self.peek() == Tok::Eof {
                break;
            }
            if self.exec_stmt()? == Flow::Quit {
                break;
            }
        }
        Ok(())
    }

    fn exec_stmt(&mut self) -> Result<Flow, String> {
        self.tick()?;
        match self.peek().clone() {
            Tok::Quit => {
                self.bump();
                Ok(Flow::Quit)
            }
            Tok::Break => {
                self.bump();
                Ok(Flow::Break)
            }
            Tok::Continue => {
                self.bump();
                Ok(Flow::Continue)
            }
            Tok::Str(s) => {
                self.bump();
                self.out.push_str(&s);
                Ok(Flow::Normal)
            }
            Tok::Print => {
                self.bump();
                loop {
                    if let Tok::Str(s) = self.peek().clone() {
                        self.bump();
                        self.out.push_str(&s);
                    } else {
                        let (val, _) = self.eval_expr()?;
                        self.out.push_str(&format_bc_number(&val, self.obase));
                    }
                    if *self.peek() == Tok::Comma {
                        self.bump();
                    } else {
                        break;
                    }
                }
                Ok(Flow::Normal)
            }
            Tok::LBrace => {
                self.bump();
                loop {
                    self.skip_seps();
                    if matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                        break;
                    }
                    let flow = self.exec_stmt()?;
                    if flow != Flow::Normal {
                        self.skip_to_rbrace();
                        return Ok(flow);
                    }
                }
                self.expect(&Tok::RBrace)?;
                Ok(Flow::Normal)
            }
            Tok::If => {
                self.bump();
                self.expect(&Tok::LParen)?;
                let (cond, _) = self.eval_expr()?;
                self.expect(&Tok::RParen)?;
                while *self.peek() == Tok::Newline {
                    self.bump();
                }
                let flow = if !cond.is_zero() {
                    let f = self.exec_stmt()?;
                    if *self.peek() == Tok::Else {
                        self.bump();
                        self.skip_stmt();
                    }
                    f
                } else {
                    self.skip_stmt();
                    if *self.peek() == Tok::Else {
                        self.bump();
                        self.exec_stmt()?
                    } else {
                        Flow::Normal
                    }
                };
                Ok(flow)
            }
            Tok::While => {
                self.bump();
                let cond_start = self.pos;
                loop {
                    self.tick()?;
                    self.pos = cond_start;
                    self.expect(&Tok::LParen)?;
                    let (cond, _) = self.eval_expr()?;
                    self.expect(&Tok::RParen)?;
                    while *self.peek() == Tok::Newline {
                        self.bump();
                    }
                    if cond.is_zero() {
                        self.skip_stmt();
                        break;
                    }
                    match self.exec_stmt()? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        Flow::Quit => return Ok(Flow::Quit),
                    }
                }
                Ok(Flow::Normal)
            }
            Tok::For => {
                self.bump();
                self.expect(&Tok::LParen)?;
                if *self.peek() != Tok::Semi {
                    let _ = self.eval_expr()?;
                }
                self.expect(&Tok::Semi)?;
                let cond_pos = self.pos;
                while !matches!(self.peek(), Tok::Semi | Tok::Eof) {
                    self.bump();
                }
                self.expect(&Tok::Semi)?;
                let step_pos = self.pos;
                let mut depth = 0usize;
                while *self.peek() != Tok::Eof {
                    match self.peek() {
                        Tok::LParen => { depth += 1; self.bump(); }
                        Tok::RParen if depth == 0 => break,
                        Tok::RParen => { depth -= 1; self.bump(); }
                        _ => { self.bump(); }
                    }
                }
                self.expect(&Tok::RParen)?;
                while *self.peek() == Tok::Newline {
                    self.bump();
                }
                let body_pos = self.pos;
                self.skip_stmt();
                let after_pos = self.pos;

                loop {
                    self.tick()?;
                    self.pos = cond_pos;
                    let keep = if *self.peek() == Tok::Semi {
                        true
                    } else {
                        !self.eval_expr()?.0.is_zero()
                    };
                    if !keep {
                        break;
                    }
                    self.pos = body_pos;
                    match self.exec_stmt()? {
                        Flow::Normal | Flow::Continue => {}
                        Flow::Break => break,
                        Flow::Quit => return Ok(Flow::Quit),
                    }
                    self.pos = step_pos;
                    if *self.peek() != Tok::RParen {
                        let _ = self.eval_expr()?;
                    }
                }
                self.pos = after_pos;
                Ok(Flow::Normal)
            }
            _ => {
                let (val, was_assign) = self.eval_expr()?;
                self.last = val.clone();
                if !was_assign {
                    self.out.push_str(&format_bc_number(&val, self.obase));
                    self.out.push('\n');
                }
                Ok(Flow::Normal)
            }
        }
    }

    fn skip_to_rbrace(&mut self) {
        let mut depth = 1usize;
        while *self.peek() != Tok::Eof && depth > 0 {
            match self.bump() {
                Tok::LBrace => depth += 1,
                Tok::RBrace => depth -= 1,
                _ => {}
            }
        }
    }

    fn skip_stmt(&mut self) {
        while *self.peek() == Tok::Newline {
            self.bump();
        }
        if *self.peek() == Tok::LBrace {
            self.bump();
            self.skip_to_rbrace();
            return;
        }
        let mut paren = 0usize;
        while !matches!(self.peek(), Tok::Eof) {
            match self.peek() {
                Tok::LParen => { paren += 1; self.bump(); }
                Tok::RParen => { paren = paren.saturating_sub(1); self.bump(); }
                Tok::Semi | Tok::Newline | Tok::RBrace if paren == 0 => break,
                _ => { self.bump(); }
            }
        }
    }

    fn eval_expr(&mut self) -> Result<(BigDecimal, bool), String> {
        self.eval_assign()
    }

    fn eval_assign(&mut self) -> Result<(BigDecimal, bool), String> {
        let save = self.pos;
        if let Tok::Ident(name) = self.peek().clone() {
            self.bump();
            let idx = if *self.peek() == Tok::LBracket {
                self.bump();
                let (iv, _) = self.eval_expr()?;
                self.expect(&Tok::RBracket)?;
                Some(iv.with_scale_round(0, RoundingMode::Down).to_i64().unwrap_or(0))
            } else {
                None
            };
            let op = self.peek().clone();
            if matches!(
                op,
                Tok::Assign | Tok::PlusEq | Tok::MinusEq | Tok::StarEq | Tok::SlashEq | Tok::PercentEq | Tok::CaretEq
            ) {
                self.bump();
                let (rhs, _) = self.eval_assign()?;
                let cur = match idx {
                    Some(k) => self.arrays.get(&(name.clone(), k)).cloned().unwrap_or_else(BigDecimal::zero),
                    None => self.get_var(&name),
                };
                let next = match op {
                    Tok::Assign => rhs,
                    Tok::PlusEq => cur + rhs,
                    Tok::MinusEq => cur - rhs,
                    Tok::StarEq => bc_mul(&cur, &rhs, self.scale),
                    Tok::SlashEq => bc_div(&cur, &rhs, self.scale)?,
                    Tok::PercentEq => bc_rem(&cur, &rhs, self.scale)?,
                    Tok::CaretEq => {
                        let e = rhs.with_scale_round(0, RoundingMode::Down).to_i64().unwrap_or(0);
                        bc_pow(&cur, e, self.scale)?
                    }
                    _ => unreachable!(),
                };
                match idx {
                    Some(k) => { self.arrays.insert((name, k), next.clone()); }
                    None => self.set_var(&name, next.clone()),
                }
                return Ok((next, true));
            }
            self.pos = save;
        }
        Ok((self.eval_or()?, false))
    }

    fn eval_or(&mut self) -> Result<BigDecimal, String> {
        let mut v = self.eval_and()?;
        while *self.peek() == Tok::Or {
            self.bump();
            let r = self.eval_and()?;
            v = if !v.is_zero() || !r.is_zero() { BigDecimal::one() } else { BigDecimal::zero() };
        }
        Ok(v)
    }

    fn eval_and(&mut self) -> Result<BigDecimal, String> {
        let mut v = self.eval_rel()?;
        while *self.peek() == Tok::And {
            self.bump();
            let r = self.eval_rel()?;
            v = if !v.is_zero() && !r.is_zero() { BigDecimal::one() } else { BigDecimal::zero() };
        }
        Ok(v)
    }

    fn eval_rel(&mut self) -> Result<BigDecimal, String> {
        let mut v = self.eval_add()?;
        while matches!(self.peek(), Tok::Eq | Tok::Ne | Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge) {
            let op = self.bump();
            let r = self.eval_add()?;
            let b = match op {
                Tok::Eq => v == r,
                Tok::Ne => v != r,
                Tok::Lt => v < r,
                Tok::Le => v <= r,
                Tok::Gt => v > r,
                Tok::Ge => v >= r,
                _ => false,
            };
            v = if b { BigDecimal::one() } else { BigDecimal::zero() };
        }
        Ok(v)
    }

    fn eval_add(&mut self) -> Result<BigDecimal, String> {
        let mut v = self.eval_mul()?;
        loop {
            match self.peek() {
                Tok::Plus => { self.bump(); v = v + self.eval_mul()?; }
                Tok::Minus => { self.bump(); v = v - self.eval_mul()?; }
                _ => break,
            }
        }
        Ok(v)
    }

    fn eval_mul(&mut self) -> Result<BigDecimal, String> {
        let mut v = self.eval_pow()?;
        loop {
            match self.peek() {
                Tok::Star => { self.bump(); let r = self.eval_pow()?; v = bc_mul(&v, &r, self.scale); }
                Tok::Slash => { self.bump(); let r = self.eval_pow()?; v = bc_div(&v, &r, self.scale)?; }
                Tok::Percent => { self.bump(); let r = self.eval_pow()?; v = bc_rem(&v, &r, self.scale)?; }
                _ => break,
            }
        }
        Ok(v)
    }

    fn eval_pow(&mut self) -> Result<BigDecimal, String> {
        let base = self.eval_unary()?;
        if *self.peek() == Tok::Caret {
            self.bump();
            let exp_val = self.eval_pow()?;
            let exp = exp_val.with_scale_round(0, RoundingMode::Down).to_i64().unwrap_or(0);
            bc_pow(&base, exp, self.scale)
        } else {
            Ok(base)
        }
    }

    fn eval_unary(&mut self) -> Result<BigDecimal, String> {
        match self.peek().clone() {
            Tok::Minus => { self.bump(); Ok(-self.eval_unary()?) }
            Tok::Plus => { self.bump(); self.eval_unary() }
            Tok::Not => {
                self.bump();
                let v = self.eval_unary()?;
                Ok(if v.is_zero() { BigDecimal::one() } else { BigDecimal::zero() })
            }
            Tok::PlusPlus | Tok::MinusMinus => {
                let inc = self.bump() == Tok::PlusPlus;
                let Tok::Ident(name) = self.bump() else {
                    return Err("++/-- requires a variable".to_string());
                };
                let next = if inc { self.get_var(&name) + BigDecimal::one() } else { self.get_var(&name) - BigDecimal::one() };
                self.set_var(&name, next.clone());
                Ok(next)
            }
            _ => self.eval_primary(),
        }
    }

    fn eval_primary(&mut self) -> Result<BigDecimal, String> {
        match self.bump() {
            Tok::Num(s) => parse_bc_literal(&s, self.ibase),
            Tok::LParen => {
                let (v, _) = self.eval_expr()?;
                self.expect(&Tok::RParen)?;
                Ok(v)
            }
            Tok::Ident(name) => {
                if *self.peek() == Tok::LParen {
                    self.bump();
                    let (arg, _) = self.eval_expr()?;
                    self.expect(&Tok::RParen)?;
                    return self.call_builtin(&name, arg);
                }
                if *self.peek() == Tok::LBracket {
                    self.bump();
                    let (iv, _) = self.eval_expr()?;
                    self.expect(&Tok::RBracket)?;
                    let k = iv.with_scale_round(0, RoundingMode::Down).to_i64().unwrap_or(0);
                    return Ok(self.arrays.get(&(name, k)).cloned().unwrap_or_else(BigDecimal::zero));
                }
                let cur = self.get_var(&name);
                if matches!(self.peek(), Tok::PlusPlus | Tok::MinusMinus) {
                    let inc = self.bump() == Tok::PlusPlus;
                    let next = if inc { &cur + BigDecimal::one() } else { &cur - BigDecimal::one() };
                    self.set_var(&name, next);
                }
                Ok(cur)
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }

    fn call_builtin(&self, name: &str, arg: BigDecimal) -> Result<BigDecimal, String> {
        match name {
            "sqrt" => bc_sqrt(&arg, self.scale),
            "scale" => Ok(BigDecimal::from(bc_scale(&arg))),
            "length" => Ok(BigDecimal::from(bc_length(&arg))),
            "e" if self.mathlib => bc_exp(&arg, self.scale),
            "l" if self.mathlib => bc_ln(&arg, self.scale),
            "a" if self.mathlib => bc_atan(&arg, self.scale),
            "s" if self.mathlib => bc_sin_cos(&arg, self.scale, false),
            "c" if self.mathlib => bc_sin_cos(&arg, self.scale, true),
            other => Err(format!("Function {other} not defined.")),
        }
    }
}

pub async fn run_bc(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut mathlib = false;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: bc [-l] [-q] [FILE...]\n\n\
                    Arbitrary-precision decimal calculator.\n\
                    \x20 -l, --mathlib   define standard math library (scale=20; s, c, a, l, e, sqrt)\n\
                    \x20 -q, --quiet     do not print banner (default)\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('l') | Long("mathlib"))) => mathlib = true,
            Ok(Some(
                Short('q')
                | Long("quiet")
                | Short('s')
                | Long("standard")
                | Short('w')
                | Long("warn"),
            )) => {}
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => files.push(s),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("bc: {e}\n").as_bytes())
                        .await;
                    return 1;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("bc: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 1;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("bc: {e}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    }

    let mut script = String::new();
    for f in &files {
        let full = resolve_path(&ctx.cwd, f);
        let read_res = ctx.vfs.lock().unwrap().read_file(&full);
        match read_res {
            Ok(b) => {
                script.push_str(&String::from_utf8_lossy(&b));
                script.push('\n');
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("bc: {f}: {}\n", e.message).as_bytes())
                    .await;
                return 1;
            }
        }
    }
    if files.is_empty() {
        let raw = stdin_pipe.drain_all_async().await;
        script.push_str(&String::from_utf8_lossy(&raw));
    }

    let toks = match tokenize(&script) {
        Ok(t) => t,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("bc: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };
    let mut eval = BcEval::new(toks, mathlib);
    if let Err(e) = eval.run() {
        let _ = stderr_pipe
            .write_all_async(format!("bc: {e}\n").as_bytes())
            .await;
        return 1;
    }
    if !eval.out.is_empty() {
        let _ = stdout_pipe.write_all_async(eval.out.as_bytes()).await;
    }
    0
}
