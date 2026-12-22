use std::fmt::Write as _;

use lexopt::prelude::*;

use crate::util::{lexopt_next_str, lexopt_val_str, read_input_bytes, write_text_output, xml_escape};

const PALETTE: [&str; 8] = [
    "#2563EB", "#10B981", "#F59E0B", "#EF4444", "#8B5CF6", "#06B6D4", "#EC4899", "#64748B",
];

#[derive(Debug, Clone)]
pub struct ChartSeries {
    pub name: String,
    pub values: Vec<f64>,
}

#[derive(Debug, Clone)]
pub struct ChartData {
    pub labels: Vec<String>,
    pub series: Vec<ChartSeries>,
}

fn parse_csv_or_json(
    bytes: &[u8],
    x_col: Option<&str>,
    y_cols: Option<&str>,
) -> Result<ChartData, String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();

    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let val: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON chart data: {e}"))?;
        if let Some(arr) = val.as_array() {
            if arr.is_empty() {
                return Err("empty JSON array".to_string());
            }
            let first_obj = arr[0]
                .as_object()
                .ok_or_else(|| "JSON array items must be objects".to_string())?;
            let keys: Vec<String> = first_obj.keys().cloned().collect();
            let x_key = x_col
                .map(|s| s.to_string())
                .unwrap_or_else(|| keys.first().cloned().unwrap_or_default());
            let y_keys: Vec<String> = if let Some(ys) = y_cols {
                ys.split(',').map(|s| s.trim().to_string()).collect()
            } else {
                keys.iter()
                    .filter(|k| **k != x_key)
                    .filter(|k| first_obj.get(*k).and_then(|v| v.as_f64()).is_some())
                    .cloned()
                    .collect()
            };
            let mut labels = Vec::with_capacity(arr.len());
            let mut series: Vec<ChartSeries> = y_keys
                .iter()
                .map(|k| ChartSeries {
                    name: k.clone(),
                    values: Vec::with_capacity(arr.len()),
                })
                .collect();
            for row in arr {
                let lbl = row
                    .get(&x_key)
                    .map(|v| match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default();
                labels.push(lbl);
                for (si, yk) in y_keys.iter().enumerate() {
                    let num = row
                        .get(yk)
                        .and_then(|v| {
                            v.as_f64()
                                .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
                        })
                        .unwrap_or(0.0);
                    series[si].values.push(num);
                }
            }
            return Ok(ChartData { labels, series });
        }
    }

    // Parse CSV
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(trimmed.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| format!("CSV header error: {e}"))?
        .iter()
        .map(|s| s.trim().to_string())
        .collect();
    if headers.len() < 2 {
        return Err("CSV must have at least 2 columns (label + value)".to_string());
    }
    let x_idx = match x_col {
        Some(xc) => headers
            .iter()
            .position(|h| h.eq_ignore_ascii_case(xc))
            .ok_or_else(|| format!("column '{xc}' not found"))?,
        None => 0,
    };
    let y_indices: Vec<usize> = match y_cols {
        Some(ys) => {
            let mut out = Vec::new();
            for yc in ys.split(',') {
                let yc = yc.trim();
                let pos = headers
                    .iter()
                    .position(|h| h.eq_ignore_ascii_case(yc))
                    .ok_or_else(|| format!("column '{yc}' not found"))?;
                out.push(pos);
            }
            out
        }
        None => (0..headers.len()).filter(|&i| i != x_idx).collect(),
    };

    let mut labels = Vec::new();
    let mut series: Vec<ChartSeries> = y_indices
        .iter()
        .map(|&i| ChartSeries {
            name: headers[i].clone(),
            values: Vec::new(),
        })
        .collect();

    for rec_res in rdr.records() {
        let rec = rec_res.map_err(|e| format!("CSV parse error: {e}"))?;
        labels.push(rec.get(x_idx).unwrap_or("").trim().to_string());
        for (si, &yi) in y_indices.iter().enumerate() {
            let v = rec
                .get(yi)
                .unwrap_or("0")
                .trim()
                .replace(',', "")
                .parse::<f64>()
                .unwrap_or(0.0);
            series[si].values.push(v);
        }
    }
    Ok(ChartData { labels, series })
}

fn fmt_num(v: f64) -> String {
    if (v - v.round()).abs() < 1e-6 && v.abs() < 1e12 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.1}")
    }
}

pub fn render_svg_chart(
    kind: &str,
    data: &ChartData,
    title: Option<&str>,
    width: u32,
    height: u32,
) -> Result<String, String> {
    if data.labels.is_empty() || data.series.is_empty() {
        return Err("chart requires non-empty labels and at least one numeric series".to_string());
    }
    match kind.to_ascii_lowercase().as_str() {
        "bar" => Ok(render_bar(data, title, width, height)),
        "hbar" => Ok(render_hbar(data, title, width, height)),
        "line" => Ok(render_line(data, title, width, height)),
        "pie" => Ok(render_pie(data, title, width, height, false)),
        "donut" => Ok(render_pie(data, title, width, height, true)),
        "gantt" => Ok(render_gantt(data, title, width, height)),
        other => Err(format!(
            "unsupported chart type '{other}' (expected bar, hbar, line, pie, donut, gantt)"
        )),
    }
}

fn svg_header(w: u32, h: u32, title: Option<&str>) -> String {
    let mut s = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" width=\"{w}\" height=\"{h}\" style=\"font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', sans-serif; background: #ffffff;\">\n\
         <rect width=\"{w}\" height=\"{h}\" fill=\"#ffffff\"/>\n"
    );
    if let Some(t) = title {
        let _ = writeln!(
            s,
            "<text x=\"{}\" y=\"32\" text-anchor=\"middle\" font-size=\"18\" font-weight=\"600\" fill=\"#0F172A\">{}</text>",
            w / 2,
            xml_escape(t)
        );
    }
    s
}

fn render_legend(s: &mut String, series: &[ChartSeries], w: u32, y: f64) {
    if series.len() <= 1 {
        return;
    }
    let item_w = 110.0;
    let total_w = item_w * (series.len() as f64);
    let mut x = ((w as f64) - total_w).max(20.0) / 2.0;
    for (idx, ser) in series.iter().enumerate() {
        let color = PALETTE[idx % PALETTE.len()];
        let _ = writeln!(
            s,
            "<rect x=\"{x:.1}\" y=\"{:.1}\" width=\"12\" height=\"12\" rx=\"2\" fill=\"{color}\"/>\
             <text x=\"{:.1}\" y=\"{:.1}\" font-size=\"12\" fill=\"#334155\">{}</text>",
            y - 10.0,
            x + 17.0,
            y,
            xml_escape(&ser.name)
        );
        x += item_w;
    }
}

fn render_bar(data: &ChartData, title: Option<&str>, w: u32, h: u32) -> String {
    let mut svg = svg_header(w, h, title);
    let top = if title.is_some() { 64.0 } else { 32.0 };
    let bottom = if data.series.len() > 1 { 72.0 } else { 48.0 };
    let left = 64.0;
    let right = 24.0;
    let pw = (w as f64 - left - right).max(100.0);
    let ph = (h as f64 - top - bottom).max(80.0);

    let max_val = data
        .series
        .iter()
        .flat_map(|s| s.values.iter().copied())
        .fold(0.0_f64, f64::max)
        .max(1.0);
    let y_max = max_val * 1.12;

    // Gridlines
    for step in 0..=4 {
        let ratio = step as f64 / 4.0;
        let gy = top + ph * (1.0 - ratio);
        let gv = y_max * ratio;
        let _ = writeln!(
            svg,
            "<line x1=\"{left:.1}\" y1=\"{gy:.1}\" x2=\"{:.1}\" y2=\"{gy:.1}\" stroke=\"#E2E8F0\" stroke-width=\"1\"/>\
             <text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" font-size=\"11\" fill=\"#64748B\">{}</text>",
            left + pw,
            left - 8.0,
            gy + 4.0,
            fmt_num(gv)
        );
    }

    let n_groups = data.labels.len();
    let n_ser = data.series.len();
    let group_w = pw / (n_groups as f64);
    let inner_w = group_w * 0.72;
    let bar_w = (inner_w / (n_ser as f64)).max(4.0);

    for (gi, lbl) in data.labels.iter().enumerate() {
        let gx = left + (gi as f64) * group_w + (group_w - inner_w) / 2.0;
        for (si, ser) in data.series.iter().enumerate() {
            let val = ser.values.get(gi).copied().unwrap_or(0.0).max(0.0);
            let bh = (val / y_max) * ph;
            let bx = gx + (si as f64) * bar_w;
            let by = top + ph - bh;
            let color = PALETTE[si % PALETTE.len()];
            let _ = writeln!(
                svg,
                "<rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{:.1}\" height=\"{bh:.1}\" rx=\"3\" fill=\"{color}\"/>",
                (bar_w - 2.0).max(2.0)
            );
            if n_ser <= 2 && n_groups <= 12 {
                let _ = writeln!(
                    svg,
                    "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"10\" fill=\"#334155\">{}</text>",
                    bx + bar_w / 2.0,
                    by - 4.0,
                    fmt_num(val)
                );
            }
        }
        let cx = left + ((gi as f64) + 0.5) * group_w;
        let _ = writeln!(
            svg,
            "<text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"11\" fill=\"#334155\">{}</text>",
            top + ph + 18.0,
            xml_escape(lbl)
        );
    }

    render_legend(&mut svg, &data.series, w, h as f64 - 16.0);
    svg.push_str("</svg>\n");
    svg
}

fn render_hbar(data: &ChartData, title: Option<&str>, w: u32, h: u32) -> String {
    let mut svg = svg_header(w, h, title);
    let top = if title.is_some() { 56.0 } else { 24.0 };
    let left = 120.0;
    let right = 56.0;
    let bottom = 36.0;
    let pw = (w as f64 - left - right).max(100.0);
    let ph = (h as f64 - top - bottom).max(80.0);
    let ser = &data.series[0];
    let max_val = ser
        .values
        .iter()
        .copied()
        .fold(0.0_f64, f64::max)
        .max(1.0);
    let row_h = ph / (data.labels.len() as f64);
    let bar_h = (row_h * 0.62).clamp(8.0, 32.0);

    for (idx, lbl) in data.labels.iter().enumerate() {
        let val = ser.values.get(idx).copied().unwrap_or(0.0).max(0.0);
        let bw = (val / max_val) * pw;
        let y = top + (idx as f64) * row_h + (row_h - bar_h) / 2.0;
        let color = PALETTE[idx % PALETTE.len()];
        let _ = writeln!(
            svg,
            "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" font-size=\"12\" fill=\"#334155\">{}</text>\
             <rect x=\"{left:.1}\" y=\"{y:.1}\" width=\"{bw:.1}\" height=\"{bar_h:.1}\" rx=\"3\" fill=\"{color}\"/>\
             <text x=\"{:.1}\" y=\"{:.1}\" font-size=\"11\" fill=\"#475569\">{}</text>",
            left - 10.0,
            y + bar_h * 0.72,
            xml_escape(lbl),
            left + bw + 6.0,
            y + bar_h * 0.72,
            fmt_num(val)
        );
    }
    svg.push_str("</svg>\n");
    svg
}

fn render_line(data: &ChartData, title: Option<&str>, w: u32, h: u32) -> String {
    let mut svg = svg_header(w, h, title);
    let top = if title.is_some() { 64.0 } else { 32.0 };
    let bottom = if data.series.len() > 1 { 72.0 } else { 48.0 };
    let left = 64.0;
    let right = 24.0;
    let pw = (w as f64 - left - right).max(100.0);
    let ph = (h as f64 - top - bottom).max(80.0);

    let max_val = data
        .series
        .iter()
        .flat_map(|s| s.values.iter().copied())
        .fold(f64::NEG_INFINITY, f64::max)
        .max(1.0);
    let min_val = data
        .series
        .iter()
        .flat_map(|s| s.values.iter().copied())
        .fold(0.0_f64, f64::min);
    let span = (max_val - min_val).max(1.0) * 1.1;

    for step in 0..=4 {
        let ratio = step as f64 / 4.0;
        let gy = top + ph * (1.0 - ratio);
        let gv = min_val + span * ratio;
        let _ = writeln!(
            svg,
            "<line x1=\"{left:.1}\" y1=\"{gy:.1}\" x2=\"{:.1}\" y2=\"{gy:.1}\" stroke=\"#E2E8F0\" stroke-width=\"1\"/>\
             <text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" font-size=\"11\" fill=\"#64748B\">{}</text>",
            left + pw,
            left - 8.0,
            gy + 4.0,
            fmt_num(gv)
        );
    }

    let n = data.labels.len();
    let x_for = |idx: usize| -> f64 {
        if n <= 1 {
            left + pw / 2.0
        } else {
            left + (idx as f64) * pw / ((n - 1) as f64)
        }
    };

    for (idx, lbl) in data.labels.iter().enumerate() {
        let x = x_for(idx);
        let _ = writeln!(
            svg,
            "<text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"11\" fill=\"#334155\">{}</text>",
            top + ph + 18.0,
            xml_escape(lbl)
        );
    }

    for (si, ser) in data.series.iter().enumerate() {
        let color = PALETTE[si % PALETTE.len()];
        let mut pts = String::new();
        for (idx, &v) in ser.values.iter().enumerate() {
            let x = x_for(idx);
            let y = top + ph * (1.0 - (v - min_val) / span);
            if idx > 0 {
                pts.push(' ');
            }
            let _ = write!(pts, "{x:.1},{y:.1}");
        }
        let _ = writeln!(
            svg,
            "<polyline fill=\"none\" stroke=\"{color}\" stroke-width=\"2.5\" points=\"{pts}\"/>"
        );
        for (idx, &v) in ser.values.iter().enumerate() {
            let x = x_for(idx);
            let y = top + ph * (1.0 - (v - min_val) / span);
            let _ = writeln!(
                svg,
                "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"4\" fill=\"{color}\" stroke=\"#ffffff\" stroke-width=\"1.5\"/>"
            );
        }
    }

    render_legend(&mut svg, &data.series, w, h as f64 - 16.0);
    svg.push_str("</svg>\n");
    svg
}

fn render_pie(data: &ChartData, title: Option<&str>, w: u32, h: u32, donut: bool) -> String {
    let mut svg = svg_header(w, h, title);
    let ser = &data.series[0];
    let total: f64 = ser.values.iter().map(|v| v.max(0.0)).sum::<f64>().max(1e-9);
    let cx = (w as f64) * 0.38;
    let cy = (h as f64) * 0.54;
    let r = (w.min(h) as f64) * 0.34;
    let mut start_angle = -std::f64::consts::FRAC_PI_2;

    for (idx, lbl) in data.labels.iter().enumerate() {
        let val = ser.values.get(idx).copied().unwrap_or(0.0).max(0.0);
        let frac = val / total;
        let sweep = frac * std::f64::consts::TAU;
        let end_angle = start_angle + sweep;
        let x1 = cx + r * start_angle.cos();
        let y1 = cy + r * start_angle.sin();
        let x2 = cx + r * end_angle.cos();
        let y2 = cy + r * end_angle.sin();
        let large_arc = if sweep > std::f64::consts::PI { 1 } else { 0 };
        let color = PALETTE[idx % PALETTE.len()];

        if (frac - 1.0).abs() < 1e-6 {
            let _ = writeln!(svg, "<circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{r:.1}\" fill=\"{color}\"/>");
        } else if frac > 0.0 {
            let _ = writeln!(
                svg,
                "<path d=\"M {cx:.1} {cy:.1} L {x1:.1} {y1:.1} A {r:.1} {r:.1} 0 {large_arc} 1 {x2:.1} {y2:.1} Z\" fill=\"{color}\" stroke=\"#ffffff\" stroke-width=\"1.5\"/>"
            );
        }

        // Right-side legend
        let lx = (w as f64) * 0.68;
        let ly = 72.0 + (idx as f64) * 24.0;
        let _ = writeln!(
            svg,
            "<rect x=\"{lx:.1}\" y=\"{:.1}\" width=\"12\" height=\"12\" rx=\"2\" fill=\"{color}\"/>\
             <text x=\"{:.1}\" y=\"{ly:.1}\" font-size=\"12\" fill=\"#334155\">{} ({:.1}%)</text>",
            ly - 10.0,
            lx + 18.0,
            xml_escape(lbl),
            frac * 100.0
        );
        start_angle = end_angle;
    }

    if donut {
        let _ = writeln!(
            svg,
            "<circle cx=\"{cx:.1}\" cy=\"{cy:.1}\" r=\"{:.1}\" fill=\"#ffffff\"/>",
            r * 0.52
        );
    }
    svg.push_str("</svg>\n");
    svg
}

fn render_gantt(data: &ChartData, title: Option<&str>, w: u32, h: u32) -> String {
    // Expects 2 numeric series: start offset and duration (or 1 series = duration from 0)
    let mut svg = svg_header(w, h, title);
    let top = if title.is_some() { 60.0 } else { 28.0 };
    let left = 130.0;
    let right = 36.0;
    let bottom = 36.0;
    let pw = (w as f64 - left - right).max(100.0);
    let ph = (h as f64 - top - bottom).max(80.0);

    let starts: Vec<f64> = if data.series.len() >= 2 {
        data.series[0].values.clone()
    } else {
        vec![0.0; data.labels.len()]
    };
    let durs: Vec<f64> = if data.series.len() >= 2 {
        data.series[1].values.clone()
    } else {
        data.series[0].values.clone()
    };
    let max_end = starts
        .iter()
        .zip(durs.iter())
        .map(|(s, d)| s + d)
        .fold(1.0_f64, f64::max);

    let row_h = ph / (data.labels.len() as f64);
    let bar_h = (row_h * 0.58).clamp(10.0, 28.0);

    for (idx, lbl) in data.labels.iter().enumerate() {
        let s = starts.get(idx).copied().unwrap_or(0.0).max(0.0);
        let d = durs.get(idx).copied().unwrap_or(1.0).max(0.1);
        let bx = left + (s / max_end) * pw;
        let bw = ((d / max_end) * pw).max(4.0);
        let y = top + (idx as f64) * row_h + (row_h - bar_h) / 2.0;
        let color = PALETTE[idx % PALETTE.len()];
        let _ = writeln!(
            svg,
            "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" font-size=\"12\" fill=\"#334155\">{}</text>\
             <rect x=\"{bx:.1}\" y=\"{y:.1}\" width=\"{bw:.1}\" height=\"{bar_h:.1}\" rx=\"4\" fill=\"{color}\"/>",
            left - 10.0,
            y + bar_h * 0.72,
            xml_escape(lbl)
        );
    }
    svg.push_str("</svg>\n");
    svg
}

pub fn render_chart_from_bytes(
    kind: &str,
    bytes: &[u8],
    x_col: Option<&str>,
    y_cols: Option<&str>,
    title: Option<&str>,
    width: u32,
    height: u32,
) -> Result<String, String> {
    let data = parse_csv_or_json(bytes, x_col, y_cols)?;
    render_svg_chart(kind, &data, title, width, height)
}

pub fn print_help() {
    let _ = write_text_output(
        None,
        "Usage: chart <bar|hbar|line|pie|donut|gantt> --from <data.csv|data.json|-> [-o <out.svg>] [--title \"...\"] [--x <col>] [--y <c1,c2>] [--width 720] [--height 420]\n",
    );
}

pub fn run_chart(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    let kind = args[0].as_str();
    let mut from_path = "-".to_string();
    let mut out_path: Option<String> = None;
    let mut title: Option<String> = None;
    let mut x_col: Option<String> = None;
    let mut y_cols: Option<String> = None;
    let mut width: u32 = 720;
    let mut height: u32 = 420;
    let mut parser = lexopt::Parser::from_args(&args[1..]);
    while let Some(arg) = parser.next().map_err(|e| format!("chart: {e}"))? {
        match arg {
            Short('h') | Long("help") => {
                print_help();
                return Ok(0);
            }
            Long("from") | Short('i') => from_path = lexopt_next_str(&mut parser)?,
            Short('o') | Long("output") => out_path = Some(lexopt_next_str(&mut parser)?),
            Long("title") => title = Some(lexopt_next_str(&mut parser)?),
            Long("x") => x_col = Some(lexopt_next_str(&mut parser)?),
            Long("y") => y_cols = Some(lexopt_next_str(&mut parser)?),
            Long("width") => {
                width = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --width")?;
            }
            Long("height") => {
                height = lexopt_next_str(&mut parser)?
                    .parse()
                    .map_err(|_| "invalid --height")?;
            }
            Value(val) => from_path = lexopt_val_str(val)?,
            other => return Err(format!("chart: {}", other.unexpected())),
        }
    }
    let bytes = read_input_bytes(&from_path)?;
    let svg = render_chart_from_bytes(
        kind,
        &bytes,
        x_col.as_deref(),
        y_cols.as_deref(),
        title.as_deref(),
        width,
        height,
    )?;
    write_text_output(out_path.as_deref(), &svg)?;
    Ok(0)
}
