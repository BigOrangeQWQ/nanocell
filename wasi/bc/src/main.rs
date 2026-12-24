use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::process;
use std::str::FromStr;

use bigdecimal::num_bigint::BigInt;
use bigdecimal::{BigDecimal, Context, One, RoundingMode, Signed, ToPrimitive, Zero};
use lexopt::prelude::*;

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

fn bc_bool(b: bool) -> BigDecimal {
    if b { BigDecimal::one() } else { BigDecimal::zero() }
}

const MAX_BC_DIGITS: u64 = 100_000;
const MAX_BC_REDUCE_ITERS: u32 = 256;
const MAX_BC_EXPR_DEPTH: usize = 256;

fn bc_div(a: &BigDecimal, b: &BigDecimal, scale: i64) -> Result<BigDecimal, String> {
    if b.is_zero() {
        return Err("Divide by zero".to_string());
    }
    let scale = scale.max(0);
    let (a_int, a_exp) = a.as_bigint_and_exponent();
    let (b_int, b_exp) = b.as_bigint_and_exponent();
    let shift = scale.saturating_sub(a_exp).saturating_add(b_exp);
    if shift.unsigned_abs() > MAX_BC_DIGITS {
        return Err("Divide scale/exponent overflow".to_string());
    }
    let q_int = if shift >= 0 {
        let pow10 = BigInt::from(10u32).pow(shift as u32);
        (a_int * pow10) / b_int
    } else {
        let pow10 = BigInt::from(10u32).pow(shift.unsigned_abs() as u32);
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
        if a.is_zero() {
            return Err("Divide by zero".to_string());
        }
        let pos_exp = exp
            .checked_neg()
            .ok_or_else(|| "Exponent overflow".to_string())?;
        let pos = bc_pow(a, pos_exp, scale.max(bc_scale(a)))?;
        return bc_div(&BigDecimal::one(), &pos, scale);
    }
    let target_scale = (bc_scale(a).saturating_mul(exp)).min(scale.max(bc_scale(a)));
    if a.is_zero() {
        return Ok(BigDecimal::from_bigint(BigInt::zero(), target_scale));
    }
    if a.is_one() {
        return Ok(bc_trunc(&BigDecimal::one(), target_scale));
    }
    let int_digits = (a.digits() as i64 - bc_scale(a)).max(1) as u64;
    let est_digits = int_digits
        .saturating_mul(exp as u64)
        .saturating_add(target_scale as u64);
    if est_digits > MAX_BC_DIGITS {
        return Err(format!(
            "Exponent result exceeds maximum precision ({MAX_BC_DIGITS} digits)"
        ));
    }
    let prec = est_digits.saturating_add(16).max(64);
    let res = a.powi_with_context(exp, &bc_context(prec));
    Ok(bc_trunc(&res, target_scale))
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
        if d.is_zero() {
            return "0".to_string();
        }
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
    (d.digits() as i64).max(bc_scale(d)).max(1)
}

// ==================== POSIX `bc` mathlib (-l) over `BigDecimal` ====================

fn bc_exp(x: &BigDecimal, scale: i64) -> Result<BigDecimal, String> {
    let scale = scale.max(0);
    let int_digits = if x.is_positive() {
        let est = x.to_f64().unwrap_or(0.0) / std::f64::consts::LN_10;
        if !est.is_finite() || est > 10_000.0 {
            return Err("exp: overflow".to_string());
        }
        est.ceil().max(1.0) as u64
    } else {
        1
    };
    let prec = int_digits
        .saturating_add(scale as u64)
        .saturating_add(16)
        .max(64);
    let ctx = Context::new(NonZeroU64::new(prec).unwrap(), RoundingMode::HalfEven);
    Ok(bc_trunc(&x.exp_with_context(&ctx), scale))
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
        if roots >= MAX_BC_REDUCE_ITERS {
            return Err("ln: argument out of range".to_string());
        }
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
        if halves >= MAX_BC_REDUCE_ITERS {
            return Err("atan: argument reduction limit exceeded".to_string());
        }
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

// ==================== Lexer & Pratt Evaluator ====================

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
    Define,
    Auto,
    Return,
    Eof,
}

fn infix_prec(tok: &Tok) -> Option<(u8, u8)> {
    match tok {
        Tok::Or => Some((1, 2)),
        Tok::And => Some((2, 3)),
        Tok::Eq | Tok::Ne | Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge => Some((3, 4)),
        Tok::Plus | Tok::Minus => Some((4, 5)),
        Tok::Star | Tok::Slash | Tok::Percent => Some((5, 6)),
        Tok::Caret => Some((6, 6)),
        _ => None,
    }
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let mut toks = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 2;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\n' {
            toks.push(Tok::Newline);
            i += 1;
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut s = String::new();
            let mut chunk_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if chunk_start < i {
                        s.push_str(&src[chunk_start..i]);
                    }
                    i += 1;
                    match bytes[i] {
                        b'n' => { s.push('\n'); i += 1; }
                        b't' => { s.push('\t'); i += 1; }
                        b'r' => { s.push('\r'); i += 1; }
                        _ => {
                            let ch = src[i..].chars().next().unwrap();
                            s.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                    chunk_start = i;
                } else {
                    i += 1;
                }
            }
            if chunk_start < i {
                s.push_str(&src[chunk_start..i]);
            }
            if i < bytes.len() {
                i += 1;
            }
            toks.push(Tok::Str(s));
            continue;
        }
        if b.is_ascii_digit()
            || (b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
            || matches!(b, b'A'..=b'F')
        {
            let start = i;
            let mut seen_dot = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_digit() || matches!(c, b'A'..=b'F') {
                    i += 1;
                } else if c == b'.' && !seen_dot {
                    seen_dot = true;
                    i += 1;
                } else {
                    break;
                }
            }
            toks.push(Tok::Num(src[start..i].to_string()));
            continue;
        }
        if b.is_ascii_lowercase() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_lowercase() || bytes[i].is_ascii_digit() || bytes[i] == b'_')
            {
                i += 1;
            }
            let id = &src[start..i];
            toks.push(match id {
                "if" => Tok::If,
                "else" => Tok::Else,
                "while" => Tok::While,
                "for" => Tok::For,
                "break" => Tok::Break,
                "continue" => Tok::Continue,
                "quit" | "halt" => Tok::Quit,
                "print" => Tok::Print,
                "define" => Tok::Define,
                "auto" => Tok::Auto,
                "return" => Tok::Return,
                _ => Tok::Ident(id.to_string()),
            });
            continue;
        }
        let next = bytes.get(i + 1).copied();
        let tok = match (b, next) {
            (b'+', Some(b'+')) => { i += 2; Tok::PlusPlus }
            (b'-', Some(b'-')) => { i += 2; Tok::MinusMinus }
            (b'+', Some(b'=')) => { i += 2; Tok::PlusEq }
            (b'-', Some(b'=')) => { i += 2; Tok::MinusEq }
            (b'*', Some(b'=')) => { i += 2; Tok::StarEq }
            (b'/', Some(b'=')) => { i += 2; Tok::SlashEq }
            (b'%', Some(b'=')) => { i += 2; Tok::PercentEq }
            (b'^', Some(b'=')) => { i += 2; Tok::CaretEq }
            (b'=', Some(b'=')) => { i += 2; Tok::Eq }
            (b'!', Some(b'=')) => { i += 2; Tok::Ne }
            (b'<', Some(b'=')) => { i += 2; Tok::Le }
            (b'>', Some(b'=')) => { i += 2; Tok::Ge }
            (b'&', Some(b'&')) => { i += 2; Tok::And }
            (b'|', Some(b'|')) => { i += 2; Tok::Or }
            (b'+', _) => { i += 1; Tok::Plus }
            (b'-', _) => { i += 1; Tok::Minus }
            (b'*', _) => { i += 1; Tok::Star }
            (b'/', _) => { i += 1; Tok::Slash }
            (b'%', _) => { i += 1; Tok::Percent }
            (b'^', _) => { i += 1; Tok::Caret }
            (b'=', _) => { i += 1; Tok::Assign }
            (b'<', _) => { i += 1; Tok::Lt }
            (b'>', _) => { i += 1; Tok::Gt }
            (b'!', _) => { i += 1; Tok::Not }
            (b'(', _) => { i += 1; Tok::LParen }
            (b')', _) => { i += 1; Tok::RParen }
            (b'{', _) => { i += 1; Tok::LBrace }
            (b'}', _) => { i += 1; Tok::RBrace }
            (b'[', _) => { i += 1; Tok::LBracket }
            (b']', _) => { i += 1; Tok::RBracket }
            (b',', _) => { i += 1; Tok::Comma }
            (b';', _) => { i += 1; Tok::Semi }
            _ => {
                let ch = src[i..].chars().next().unwrap_or('\0');
                return Err(format!("unexpected character '{ch}'"));
            }
        };
        toks.push(tok);
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Flow {
    Normal,
    Break,
    Continue,
    Return(BigDecimal),
    Quit,
}

#[derive(Clone)]
struct BcFunc {
    params: Vec<String>,
    autos: Vec<String>,
    body_pos: usize,
}

struct BcEval<W: Write> {
    toks: Vec<Tok>,
    pos: usize,
    vars: HashMap<String, BigDecimal>,
    arrays: HashMap<(String, i64), BigDecimal>,
    funcs: HashMap<String, BcFunc>,
    scale: i64,
    ibase: u32,
    obase: u32,
    last: BigDecimal,
    mathlib: bool,
    out: W,
    broken_pipe: bool,
    steps: usize,
    call_depth: usize,
    expr_depth: usize,
}

impl<W: Write> BcEval<W> {
    fn new(toks: Vec<Tok>, mathlib: bool, out: W) -> Self {
        Self {
            toks,
            pos: 0,
            vars: HashMap::new(),
            arrays: HashMap::new(),
            funcs: HashMap::new(),
            scale: if mathlib { 20 } else { 0 },
            ibase: 10,
            obase: 10,
            last: BigDecimal::zero(),
            mathlib,
            out,
            broken_pipe: false,
            steps: 0,
            call_depth: 0,
            expr_depth: 0,
        }
    }

    fn write_out(&mut self, s: &str) -> Result<bool, String> {
        if self.broken_pipe {
            return Ok(false);
        }
        if let Err(e) = self.out.write_all(s.as_bytes()) {
            if e.kind() == io::ErrorKind::BrokenPipe {
                self.broken_pipe = true;
                return Ok(false);
            }
            return Err(e.to_string());
        }
        Ok(true)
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
            if matches!(self.exec_stmt()?, Flow::Quit) {
                break;
            }
        }
        Ok(())
    }

    fn parse_ident_list(&mut self) -> Result<Vec<String>, String> {
        let mut names = Vec::new();
        while let Tok::Ident(n) = self.peek().clone() {
            self.bump();
            if *self.peek() == Tok::LBracket {
                self.bump();
                self.expect(&Tok::RBracket)?;
            }
            names.push(n);
            if *self.peek() == Tok::Comma {
                self.bump();
            } else {
                break;
            }
        }
        Ok(names)
    }

    fn exec_stmt(&mut self) -> Result<Flow, String> {
        if self.broken_pipe {
            return Ok(Flow::Quit);
        }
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
            Tok::Return => {
                self.bump();
                let val = if matches!(
                    self.peek(),
                    Tok::Newline | Tok::Semi | Tok::RBrace | Tok::Eof
                ) {
                    BigDecimal::zero()
                } else {
                    self.eval_expr()?.0
                };
                Ok(Flow::Return(val))
            }
            Tok::Define => {
                self.bump();
                let Tok::Ident(name) = self.bump() else {
                    return Err("expected function name after 'define'".to_string());
                };
                self.expect(&Tok::LParen)?;
                let params = self.parse_ident_list()?;
                self.expect(&Tok::RParen)?;
                while *self.peek() == Tok::Newline {
                    self.bump();
                }
                self.expect(&Tok::LBrace)?;
                self.skip_seps();
                let mut autos = Vec::new();
                while *self.peek() == Tok::Auto {
                    self.bump();
                    autos.extend(self.parse_ident_list()?);
                    self.skip_seps();
                }
                let body_pos = self.pos;
                self.skip_to_rbrace();
                self.funcs.insert(name, BcFunc { params, autos, body_pos });
                Ok(Flow::Normal)
            }
            Tok::Str(s) => {
                self.bump();
                if !self.write_out(&s)? {
                    return Ok(Flow::Quit);
                }
                Ok(Flow::Normal)
            }
            Tok::Print => {
                self.bump();
                loop {
                    if let Tok::Str(s) = self.peek().clone() {
                        self.bump();
                        if !self.write_out(&s)? {
                            return Ok(Flow::Quit);
                        }
                    } else {
                        let (val, _) = self.eval_expr()?;
                        let formatted = format_bc_number(&val, self.obase);
                        if !self.write_out(&formatted)? {
                            return Ok(Flow::Quit);
                        }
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
                        flow @ (Flow::Quit | Flow::Return(_)) => return Ok(flow),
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
                        flow @ (Flow::Quit | Flow::Return(_)) => {
                            self.pos = after_pos;
                            return Ok(flow);
                        }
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
                    let formatted = format_bc_number(&val, self.obase);
                    if !self.write_out(&formatted)? || !self.write_out("\n")? {
                        return Ok(Flow::Quit);
                    }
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
        if self.expr_depth >= MAX_BC_EXPR_DEPTH {
            return Err(format!(
                "expression nesting depth exceeded ({MAX_BC_EXPR_DEPTH})"
            ));
        }
        self.expr_depth += 1;
        let res = self.eval_assign();
        self.expr_depth -= 1;
        res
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
                Tok::Assign
                    | Tok::PlusEq
                    | Tok::MinusEq
                    | Tok::StarEq
                    | Tok::SlashEq
                    | Tok::PercentEq
                    | Tok::CaretEq
            ) {
                self.bump();
                let (rhs, _) = self.eval_assign()?;
                let cur = match idx {
                    Some(k) => self
                        .arrays
                        .get(&(name.clone(), k))
                        .cloned()
                        .unwrap_or_else(BigDecimal::zero),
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
                    Some(k) => {
                        self.arrays.insert((name, k), next.clone());
                    }
                    None => self.set_var(&name, next.clone()),
                }
                return Ok((next, true));
            }
            self.pos = save;
        }
        Ok((self.eval_bin(1)?, false))
    }

    fn eval_bin(&mut self, min_prec: u8) -> Result<BigDecimal, String> {
        let mut lhs = self.eval_unary()?;
        while let Some((lbp, rbp)) = infix_prec(self.peek()) {
            if lbp < min_prec {
                break;
            }
            let op = self.bump();
            let rhs = self.eval_bin(rbp)?;
            lhs = match op {
                Tok::Or => bc_bool(!lhs.is_zero() || !rhs.is_zero()),
                Tok::And => bc_bool(!lhs.is_zero() && !rhs.is_zero()),
                Tok::Eq => bc_bool(lhs == rhs),
                Tok::Ne => bc_bool(lhs != rhs),
                Tok::Lt => bc_bool(lhs < rhs),
                Tok::Le => bc_bool(lhs <= rhs),
                Tok::Gt => bc_bool(lhs > rhs),
                Tok::Ge => bc_bool(lhs >= rhs),
                Tok::Plus => lhs + rhs,
                Tok::Minus => lhs - rhs,
                Tok::Star => bc_mul(&lhs, &rhs, self.scale),
                Tok::Slash => bc_div(&lhs, &rhs, self.scale)?,
                Tok::Percent => bc_rem(&lhs, &rhs, self.scale)?,
                Tok::Caret => {
                    let exp = rhs.with_scale_round(0, RoundingMode::Down).to_i64().unwrap_or(0);
                    bc_pow(&lhs, exp, self.scale)?
                }
                _ => unreachable!(),
            };
        }
        Ok(lhs)
    }

    fn eval_unary(&mut self) -> Result<BigDecimal, String> {
        match self.peek().clone() {
            Tok::Minus => { self.bump(); Ok(-self.eval_unary()?) }
            Tok::Plus => { self.bump(); self.eval_unary() }
            Tok::Not => { self.bump(); Ok(bc_bool(self.eval_unary()?.is_zero())) }
            Tok::PlusPlus | Tok::MinusMinus => {
                let inc = self.bump() == Tok::PlusPlus;
                let Tok::Ident(name) = self.bump() else {
                    return Err("++/-- requires a variable".to_string());
                };
                let cur = self.get_var(&name);
                let next = if inc { cur + BigDecimal::one() } else { cur - BigDecimal::one() };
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
                    let mut args = Vec::new();
                    if *self.peek() != Tok::RParen {
                        loop {
                            let (v, _) = self.eval_expr()?;
                            args.push(v);
                            if *self.peek() == Tok::Comma {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&Tok::RParen)?;
                    if let Some(func) = self.funcs.get(&name).cloned() {
                        return self.call_user_func(func, args);
                    }
                    if args.len() == 1 {
                        return self.call_builtin(&name, args.pop().unwrap());
                    }
                    return Err(format!("Function {name} not defined."));
                }
                if *self.peek() == Tok::LBracket {
                    self.bump();
                    let (iv, _) = self.eval_expr()?;
                    self.expect(&Tok::RBracket)?;
                    let k = iv.with_scale_round(0, RoundingMode::Down).to_i64().unwrap_or(0);
                    return Ok(self
                        .arrays
                        .get(&(name, k))
                        .cloned()
                        .unwrap_or_else(BigDecimal::zero));
                }
                let cur = self.get_var(&name);
                if matches!(self.peek(), Tok::PlusPlus | Tok::MinusMinus) {
                    let inc = self.bump() == Tok::PlusPlus;
                    let next = if inc {
                        &cur + BigDecimal::one()
                    } else {
                        &cur - BigDecimal::one()
                    };
                    self.set_var(&name, next);
                }
                Ok(cur)
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }

    fn call_user_func(&mut self, func: BcFunc, args: Vec<BigDecimal>) -> Result<BigDecimal, String> {
        if self.call_depth >= 128 {
            return Err("recursion depth limit exceeded".to_string());
        }
        self.call_depth += 1;
        let saved_pos = self.pos;
        let mut saved_vars: Vec<(String, Option<BigDecimal>)> =
            Vec::with_capacity(func.params.len() + func.autos.len());
        for (i, p) in func.params.iter().enumerate() {
            saved_vars.push((p.clone(), self.vars.get(p).cloned()));
            let val = args.get(i).cloned().unwrap_or_else(BigDecimal::zero);
            self.vars.insert(p.clone(), val);
        }
        for a in &func.autos {
            saved_vars.push((a.clone(), self.vars.get(a).cloned()));
            self.vars.insert(a.clone(), BigDecimal::zero());
        }

        self.pos = func.body_pos;
        let mut result = Ok(BigDecimal::zero());
        loop {
            self.skip_seps();
            if matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                break;
            }
            match self.exec_stmt() {
                Ok(Flow::Normal) => {}
                Ok(Flow::Return(v)) => {
                    result = Ok(v);
                    break;
                }
                Ok(Flow::Quit) => {
                    result = Ok(BigDecimal::zero());
                    break;
                }
                Ok(Flow::Break | Flow::Continue) => break,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }

        for (k, prev) in saved_vars.into_iter().rev() {
            match prev {
                Some(v) => {
                    self.vars.insert(k, v);
                }
                None => {
                    self.vars.remove(&k);
                }
            }
        }
        self.pos = saved_pos;
        self.call_depth -= 1;
        result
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

fn run() -> Result<(), String> {
    let mut mathlib = false;
    let mut files: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('h') | Long("help") => {
                let _ = write!(
                    io::stdout(),
                    "Usage: bc [-l] [-q] [-s] [-w] [-v] [FILE...]\n\n\
                     Arbitrary-precision decimal calculator.\n\
                     \x20 -l, --mathlib   define standard math library (scale=20; s, c, a, l, e, sqrt)\n\
                     \x20 -q, --quiet     do not print banner (default)\n\
                     \x20 -v, --version   print version information\n"
                );
                return Ok(());
            }
            Short('v') | Long("version") => {
                let _ = writeln!(io::stdout(), "bc 1.0 (nanocell)");
                return Ok(());
            }
            Short('l') | Long("mathlib") => mathlib = true,
            Short('q' | 's' | 'w') | Long("quiet" | "standard" | "warn") => {}
            Value(val) => files.push(val.string().map_err(|e| e.to_string())?),
            other => return Err(other.unexpected().to_string()),
        }
    }

    let mut script = String::new();
    for f in &files {
        let content = fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
        script.push_str(&content);
        script.push('\n');
    }
    if files.is_empty() {
        io::stdin()
            .read_to_string(&mut script)
            .map_err(|e| e.to_string())?;
    }

    let toks = tokenize(&script)?;
    drop(script);
    let stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    let mut eval = BcEval::new(toks, mathlib, stdout);
    eval.run()?;
    if !eval.broken_pipe {
        match eval.out.flush() {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    if let Err(err) = run() {
        let _ = writeln!(io::stderr(), "bc: {err}");
        process::exit(1);
    }
}
