use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::process;

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    match run() {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "strings: {err}");
            process::exit(1);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Radix {
    None,
    Octal,
    Decimal,
    Hex,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// 7-bit single-byte characters (`-e s`, default)
    Single7,
    /// 8-bit single-byte characters (`-e S`)
    Single8,
    /// 16-bit big-endian (`-e b`)
    Utf16Be,
    /// 16-bit little-endian (`-e l`)
    Utf16Le,
    /// 32-bit big-endian (`-e B`)
    Utf32Be,
    /// 32-bit little-endian (`-e L`)
    Utf32Le,
}

impl Encoding {
    fn char_bytes(self) -> usize {
        match self {
            Encoding::Single7 | Encoding::Single8 => 1,
            Encoding::Utf16Be | Encoding::Utf16Le => 2,
            Encoding::Utf32Be | Encoding::Utf32Le => 4,
        }
    }
}

struct Options {
    min_len: usize,
    radix: Radix,
    encoding: Encoding,
    print_filename: bool,
    include_all_whitespace: bool,
    separator: Vec<u8>,
    files: Vec<String>,
    show_help: bool,
    show_version: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            min_len: 4,
            radix: Radix::None,
            encoding: Encoding::Single7,
            print_filename: false,
            include_all_whitespace: false,
            separator: vec![b'\n'],
            files: Vec::new(),
            show_help: false,
            show_version: false,
        }
    }
}

fn parse_min_len(raw: &str) -> Result<usize, String> {
    let n: usize = raw
        .parse()
        .map_err(|_| format!("invalid minimum string length {raw}"))?;
    if n == 0 {
        return Err(format!("invalid minimum string length {raw}"));
    }
    Ok(n)
}

fn parse_radix(raw: &str) -> Result<Radix, String> {
    match raw {
        "o" => Ok(Radix::Octal),
        "d" => Ok(Radix::Decimal),
        "x" => Ok(Radix::Hex),
        other => Err(format!("invalid radix: {other}")),
    }
}

fn parse_encoding(raw: &str) -> Result<Encoding, String> {
    match raw {
        "s" => Ok(Encoding::Single7),
        "S" => Ok(Encoding::Single8),
        "b" => Ok(Encoding::Utf16Be),
        "l" => Ok(Encoding::Utf16Le),
        "B" => Ok(Encoding::Utf32Be),
        "L" => Ok(Encoding::Utf32Le),
        other => Err(format!("invalid encoding: {other}")),
    }
}

fn validate_unicode_method(raw: &str) -> Result<(), String> {
    match raw {
        "d" | "default" | "l" | "locale" | "e" | "escape" | "x" | "hex" | "h" | "highlight"
        | "i" | "invalid" => Ok(()),
        other => Err(format!("invalid argument to -U/--unicode: {other}")),
    }
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut opts = Options::default();
    let mut i = 0;
    let mut end_of_flags = false;

    while i < args.len() {
        let arg = &args[i];
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }

        // In GNU binutils strings, standalone `-` acts as `-a` (scan entire file)
        // and does not count as a filename operand; if no filenames are provided,
        // stdin is scanned.
        if arg == "-" {
            i += 1;
            continue;
        }

        if !end_of_flags && arg.starts_with("--") {
            if arg == "--all" || arg == "--data" {
                // Full scan is always used in this raw-byte implementation.
            } else if arg == "--print-file-name" {
                opts.print_filename = true;
            } else if arg == "--include-all-whitespace" {
                opts.include_all_whitespace = true;
            } else if arg == "--help" {
                opts.show_help = true;
                return Ok(opts);
            } else if arg == "--version" {
                opts.show_version = true;
                return Ok(opts);
            } else if let Some(v) = arg.strip_prefix("--bytes=") {
                opts.min_len = parse_min_len(v)?;
            } else if arg == "--bytes" {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option '--bytes' requires an argument".to_string())?;
                opts.min_len = parse_min_len(v)?;
            } else if let Some(v) = arg.strip_prefix("--radix=") {
                opts.radix = parse_radix(v)?;
            } else if arg == "--radix" {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option '--radix' requires an argument".to_string())?;
                opts.radix = parse_radix(v)?;
            } else if let Some(v) = arg.strip_prefix("--encoding=") {
                opts.encoding = parse_encoding(v)?;
            } else if arg == "--encoding" {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option '--encoding' requires an argument".to_string())?;
                opts.encoding = parse_encoding(v)?;
            } else if let Some(v) = arg.strip_prefix("--output-separator=") {
                opts.separator = v.as_bytes().to_vec();
            } else if arg == "--output-separator" {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option '--output-separator' requires an argument".to_string())?;
                opts.separator = v.as_bytes().to_vec();
            } else if arg.starts_with("--target=") {
                // Accepted for GNU CLI compatibility.
            } else if arg == "--target" {
                i += 1;
                if i >= args.len() {
                    return Err("option '--target' requires an argument".to_string());
                }
            } else if let Some(v) = arg.strip_prefix("--unicode=") {
                validate_unicode_method(v)?;
            } else if arg == "--unicode" {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "option '--unicode' requires an argument".to_string())?;
                validate_unicode_method(v)?;
            } else {
                return Err(format!("unrecognized option '{arg}'"));
            }
            i += 1;
            continue;
        }

        if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
            let body = &arg[1..];
            // Legacy `-<number>` syntax (e.g. `strings -6 file`)
            if body.bytes().all(|b| b.is_ascii_digit()) {
                opts.min_len = parse_min_len(body)?;
                i += 1;
                continue;
            }

            let mut chars = body.chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    'a' | 'd' => {}
                    'f' => opts.print_filename = true,
                    'o' => opts.radix = Radix::Octal,
                    'w' => opts.include_all_whitespace = true,
                    'h' | 'H' => {
                        opts.show_help = true;
                        return Ok(opts);
                    }
                    'v' | 'V' => {
                        opts.show_version = true;
                        return Ok(opts);
                    }
                    'n' => {
                        let rest: String = chars.collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            args.get(i)
                                .ok_or_else(|| "option requires an argument -- 'n'".to_string())?
                                .clone()
                        };
                        opts.min_len = parse_min_len(&val)?;
                        break;
                    }
                    't' => {
                        let rest: String = chars.collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            args.get(i)
                                .ok_or_else(|| "option requires an argument -- 't'".to_string())?
                                .clone()
                        };
                        opts.radix = parse_radix(&val)?;
                        break;
                    }
                    'e' => {
                        let rest: String = chars.collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            args.get(i)
                                .ok_or_else(|| "option requires an argument -- 'e'".to_string())?
                                .clone()
                        };
                        opts.encoding = parse_encoding(&val)?;
                        break;
                    }
                    's' => {
                        let rest: String = chars.collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            args.get(i)
                                .ok_or_else(|| "option requires an argument -- 's'".to_string())?
                                .clone()
                        };
                        opts.separator = val.into_bytes();
                        break;
                    }
                    'T' => {
                        let rest: String = chars.collect();
                        if rest.is_empty() {
                            i += 1;
                            if i >= args.len() {
                                return Err("option requires an argument -- 'T'".to_string());
                            }
                        }
                        break;
                    }
                    'U' => {
                        let rest: String = chars.collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            args.get(i)
                                .ok_or_else(|| "option requires an argument -- 'U'".to_string())?
                                .clone()
                        };
                        validate_unicode_method(&val)?;
                        break;
                    }
                    '0'..='9' => {
                        let mut num = String::new();
                        num.push(ch);
                        for c in chars.by_ref() {
                            num.push(c);
                        }
                        opts.min_len = parse_min_len(&num)?;
                        break;
                    }
                    other => return Err(format!("invalid option -- '{other}'")),
                }
            }
            i += 1;
            continue;
        }

        opts.files.push(arg.clone());
        i += 1;
    }

    Ok(opts)
}

#[inline]
fn is_graphic(code: u32, encoding: Encoding, include_all_whitespace: bool) -> bool {
    if code > 255 {
        return false;
    }
    let b = code as u8;
    if (0x20..=0x7e).contains(&b) || b == b'\t' {
        return true;
    }
    if encoding == Encoding::Single8 && b >= 0x80 {
        return true;
    }
    if include_all_whitespace && matches!(b, b'\n' | b'\r' | 0x0b | 0x0c) {
        return true;
    }
    false
}

/// Read one encoded character from `reader`, returning `Ok(None)` on EOF (including
/// a truncated trailing multi-byte sequence, matching GNU `strings.c`).
fn read_encoded_char<R: Read>(
    reader: &mut R,
    encoding: Encoding,
    address: &mut u64,
) -> io::Result<Option<u32>> {
    let n = encoding.char_bytes();
    let mut raw = [0u8; 4];
    let mut read_total = 0;
    while read_total < n {
        match reader.read(&mut raw[read_total..n]) {
            Ok(0) => return Ok(None),
            Ok(k) => {
                read_total += k;
                *address += k as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let val = match encoding {
        Encoding::Single7 | Encoding::Single8 => raw[0] as u32,
        Encoding::Utf16Be => u16::from_be_bytes([raw[0], raw[1]]) as u32,
        Encoding::Utf16Le => u16::from_le_bytes([raw[0], raw[1]]) as u32,
        Encoding::Utf32Be => u32::from_be_bytes(raw),
        Encoding::Utf32Le => u32::from_le_bytes(raw),
    };
    Ok(Some(val))
}

fn write_prefix<W: Write>(
    out: &mut W,
    filename: &str,
    start_offset: u64,
    opts: &Options,
) -> io::Result<()> {
    if opts.print_filename {
        write!(out, "{filename}: ")?;
    }
    match opts.radix {
        Radix::None => {}
        Radix::Octal => write!(out, "{start_offset:7o} ")?,
        Radix::Decimal => write!(out, "{start_offset:7} ")?,
        Radix::Hex => write!(out, "{start_offset:7x} ")?,
    }
    Ok(())
}

/// Stream printable strings from `reader` into `out`.
/// Returns `Ok(true)` if finished normally, `Ok(false)` if downstream closed (`BrokenPipe`).
fn scan_stream<R: Read, W: Write>(
    reader: &mut R,
    out: &mut W,
    filename: &str,
    opts: &Options,
) -> io::Result<bool> {
    let char_bytes = opts.encoding.char_bytes() as u64;
    let mut address: u64 = 0;
    let mut pending: Vec<u8> = Vec::with_capacity(opts.min_len.min(4096));
    let mut start_offset: u64 = 0;
    let mut in_string = false;

    // Fast path for single-byte encodings (`-e s` / `-e S`): read chunks directly
    // instead of calling `read()` 1 byte at a time.
    if matches!(opts.encoding, Encoding::Single7 | Encoding::Single8) {
        let mut chunk = [0u8; 65536];
        loop {
            let n = match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(k) => k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            for &b in &chunk[..n] {
                let cur_offset = address;
                address += 1;
                if is_graphic(b as u32, opts.encoding, opts.include_all_whitespace) {
                    if in_string {
                        if let Err(e) = out.write_all(&[b]) {
                            return handle_write_err(e);
                        }
                    } else {
                        if pending.is_empty() {
                            start_offset = cur_offset;
                        }
                        pending.push(b);
                        if pending.len() >= opts.min_len {
                            if let Err(e) = write_prefix(out, filename, start_offset, opts)
                                .and_then(|()| out.write_all(&pending))
                            {
                                return handle_write_err(e);
                            }
                            pending.clear();
                            in_string = true;
                        }
                    }
                } else if in_string {
                    if let Err(e) = out.write_all(&opts.separator) {
                        return handle_write_err(e);
                    }
                    in_string = false;
                } else if !pending.is_empty() {
                    pending.clear();
                }
            }
        }
    } else {
        while let Some(code) = read_encoded_char(reader, opts.encoding, &mut address)? {
            let cur_offset = address - char_bytes;
            if is_graphic(code, opts.encoding, opts.include_all_whitespace) {
                let b = code as u8;
                if in_string {
                    if let Err(e) = out.write_all(&[b]) {
                        return handle_write_err(e);
                    }
                } else {
                    if pending.is_empty() {
                        start_offset = cur_offset;
                    }
                    pending.push(b);
                    if pending.len() >= opts.min_len {
                        if let Err(e) = write_prefix(out, filename, start_offset, opts)
                            .and_then(|()| out.write_all(&pending))
                        {
                            return handle_write_err(e);
                        }
                        pending.clear();
                        in_string = true;
                    }
                }
            } else if in_string {
                if let Err(e) = out.write_all(&opts.separator) {
                    return handle_write_err(e);
                }
                in_string = false;
            } else if !pending.is_empty() {
                pending.clear();
            }
        }
    }

    if in_string {
        if let Err(e) = out.write_all(&opts.separator) {
            return handle_write_err(e);
        }
    }

    Ok(true)
}

fn handle_write_err(err: io::Error) -> io::Result<bool> {
    if err.kind() == io::ErrorKind::BrokenPipe {
        Ok(false)
    } else {
        Err(err)
    }
}

fn print_help() {
    let _ = write!(
        io::stdout(),
        "Usage: strings [option(s)] [file(s)]\n\
         Display printable strings in [file(s)] (stdin by default)\n\
         The options are:\n\
         \x20 -a - --all                Scan the entire file\n\
         \x20 -d --data                 Only scan data sections (accepted)\n\
         \x20 -f --print-file-name      Print the name of the file before each string\n\
         \x20 -n --bytes=[number]       Locate & print any sequence of at least [number]\n\
         \x20 -<number>                   displayable characters (default 4)\n\
         \x20 -t --radix={{o,d,x}}        Print the location of the string in base 8, 10 or 16\n\
         \x20 -w --include-all-whitespace Include all whitespace as valid string characters\n\
         \x20 -o                        An alias for --radix=o\n\
         \x20 -e --encoding={{s,S,b,l,B,L}} Select character size and endianness\n\
         \x20 -s --output-separator=<str> String used to separate strings in output\n\
         \x20 -h --help                 Display this information\n\
         \x20 -v -V --version           Print the program's version number\n"
    );
}

fn run() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = parse_args(&args)?;

    if opts.show_help {
        print_help();
        return Ok(0);
    }
    if opts.show_version {
        let _ = writeln!(io::stdout(), "nanocell-strings 0.1.0");
        return Ok(0);
    }

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(65536, stdout.lock());
    let mut had_err = false;

    if opts.files.is_empty() {
        let stdin = io::stdin();
        let mut reader = BufReader::with_capacity(65536, stdin.lock());
        match scan_stream(&mut reader, &mut out, "{standard input}", &opts) {
            Ok(true) => {}
            Ok(false) => return Ok(0),
            Err(e) => {
                let _ = writeln!(io::stderr(), "strings: {{standard input}}: {e}");
                had_err = true;
            }
        }
    } else {
        for path in &opts.files {
            match fs::metadata(path) {
                Ok(meta) if meta.is_dir() => {
                    let _ = writeln!(io::stderr(), "strings: Warning: '{path}' is a directory");
                    had_err = true;
                    continue;
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "strings: '{path}': {e}");
                    had_err = true;
                    continue;
                }
                Ok(_) => {}
            }

            let file = match File::open(path) {
                Ok(f) => f,
                Err(e) => {
                    let _ = writeln!(io::stderr(), "strings: '{path}': {e}");
                    had_err = true;
                    continue;
                }
            };

            let mut reader = BufReader::with_capacity(65536, file);
            match scan_stream(&mut reader, &mut out, path, &opts) {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(e) => {
                    let _ = writeln!(io::stderr(), "strings: '{path}': {e}");
                    had_err = true;
                }
            }
        }
    }

    if let Err(e) = out.flush() {
        if e.kind() != io::ErrorKind::BrokenPipe {
            return Err(e.to_string());
        }
    }

    Ok(if had_err { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run_mem(data: &[u8], args: &[&str]) -> String {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let opts = parse_args(&owned).unwrap();
        let mut reader = Cursor::new(data);
        let mut out = Vec::new();
        scan_stream(&mut reader, &mut out, "test.bin", &opts).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn basic_and_min_len() {
        let data = b"\x00ab\x00hello\x00xyz\x00world123\x00";
        assert_eq!(run_mem(data, &[]), "hello\nworld123\n");
        assert_eq!(run_mem(data, &["-n", "2"]), "ab\nhello\nxyz\nworld123\n");
        assert_eq!(run_mem(data, &["-6"]), "world123\n");
    }

    #[test]
    fn radix_and_filename() {
        let data = b"\x00\x00hello\x00\x00\x00world";
        assert_eq!(
            run_mem(data, &["-t", "d"]),
            "      2 hello\n     10 world\n"
        );
        assert_eq!(
            run_mem(data, &["-t", "x", "-f"]),
            "test.bin:       2 hello\ntest.bin:       a world\n"
        );
        assert_eq!(
            run_mem(data, &["-o"]),
            "      2 hello\n     12 world\n"
        );
    }

    #[test]
    fn encodings_utf16_and_utf32() {
        // UTF-16LE: "Test" at offset 2
        let mut utf16le = vec![0x00, 0x00];
        for b in b"Test" {
            utf16le.push(*b);
            utf16le.push(0x00);
        }
        assert_eq!(run_mem(&utf16le, &["-e", "l", "-t", "d"]), "      2 Test\n");

        // UTF-16BE: "Nano" at offset 0
        let mut utf16be = Vec::new();
        for b in b"Nano" {
            utf16be.push(0x00);
            utf16be.push(*b);
        }
        assert_eq!(run_mem(&utf16be, &["-e", "b"]), "Nano\n");

        // UTF-32LE: "Cell"
        let mut utf32le = Vec::new();
        for b in b"Cell" {
            utf32le.extend_from_slice(&[*b, 0, 0, 0]);
        }
        assert_eq!(run_mem(&utf32le, &["-e", "L"]), "Cell\n");
    }

    #[test]
    fn whitespace_and_separator() {
        let data = b"hello\nworld\x00foo\tbar";
        assert_eq!(run_mem(data, &[]), "hello\nworld\nfoo\tbar\n");
        assert_eq!(run_mem(data, &["-w"]), "hello\nworld\nfoo\tbar\n");
        assert_eq!(run_mem(b"ab\ncd\x00", &["-w", "-n", "4"]), "ab\ncd\n");
        assert_eq!(run_mem(b"hello\x00world", &["-s", ","]), "hello,world,");
    }

    #[test]
    fn single_8bit_encoding() {
        let data = b"\x00\xc3\xa9\xc3\xa9\x00";
        let opts = parse_args(&["-e".to_string(), "S".to_string()]).unwrap();
        let mut reader = Cursor::new(data);
        let mut out = Vec::new();
        scan_stream(&mut reader, &mut out, "test.bin", &opts).unwrap();
        assert_eq!(out, b"\xc3\xa9\xc3\xa9\n");
    }
}
