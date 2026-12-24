use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufWriter, Cursor, Write};
use std::path::Path;

use calamine::{Data, Reader, open_workbook_auto_from_rs};
use lexopt::prelude::*;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader as XmlReader, Writer as XmlWriter};
use rust_xlsxwriter::{Format, Formula, Workbook};
use serde::Serialize;

use crate::ooxml_common::{
    parse_rels, read_zip_entry, rewrite_xml_section, write_empty_xml_el,
};
use crate::util::{
    col_to_letters, create_buffered_file, format_md_table, md_escape_cell, parse_a1_range,
    parse_a1_ref, read_input_bytes, write_bytes_output, write_json_output, write_text_output,
    xml_attr,
};

const MAX_EXCEL_CELLS: u64 = 2_000_000;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SheetInfo {
    pub name: String,
    pub rows: usize,
    pub cols: usize,
    pub headers: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkbookInfo {
    pub format: String,
    pub sheet_count: usize,
    pub sheets: Vec<SheetInfo>,
}

pub(crate) fn data_to_string(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        Data::String(s) => s.clone(),
        Data::Int(i) => i.to_string(),
        Data::Float(f) => {
            if f.fract() == 0.0 && f.abs() < 1e15 {
                format!("{}", *f as i64)
            } else {
                f.to_string()
            }
        }
        Data::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Data::DateTime(dt) => {
            if let Some(naive) = dt.as_datetime() {
                naive.to_string()
            } else {
                dt.as_f64().to_string()
            }
        }
        Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
        Data::Error(e) => format!("#{e:?}"),
    }
}

fn data_to_json(cell: &Data) -> serde_json::Value {
    match cell {
        Data::Empty => serde_json::Value::Null,
        Data::String(s) => serde_json::Value::String(s.clone()),
        Data::Int(i) => serde_json::Value::from(*i),
        Data::Float(f) => {
            if f.fract() == 0.0 && f.abs() < 1e15 {
                serde_json::Value::from(*f as i64)
            } else {
                serde_json::Number::from_f64(*f)
                    .map(serde_json::Value::Number)
                    .unwrap_or_else(|| serde_json::Value::String(f.to_string()))
            }
        }
        Data::Bool(b) => serde_json::Value::Bool(*b),
        Data::DateTime(_) | Data::DateTimeIso(_) | Data::DurationIso(_) | Data::Error(_) => {
            serde_json::Value::String(data_to_string(cell))
        }
    }
}

pub fn inspect_workbook(bytes: &[u8], format_label: &str) -> Result<WorkbookInfo, String> {
    let mut wb = open_workbook_auto_from_rs(Cursor::new(bytes))
        .map_err(|e| format!("failed to open spreadsheet: {e}"))?;
    let names = wb.sheet_names().to_vec();
    let mut sheets = Vec::with_capacity(names.len());
    for name in names {
        let (rows, cols, headers) = match wb.worksheet_range(&name) {
            Ok(range) => {
                let (h, w) = range.get_size();
                let headers = if h > 0 {
                    range
                        .rows()
                        .next()
                        .map(|r| r.iter().map(data_to_string).collect())
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                (h, w, headers)
            }
            Err(_) => (0, 0, Vec::new()),
        };
        sheets.push(SheetInfo {
            name,
            rows,
            cols,
            headers,
        });
    }
    Ok(WorkbookInfo {
        format: format_label.to_string(),
        sheet_count: sheets.len(),
        sheets,
    })
}

fn resolve_sheet_name(sheet_names: &[String], selector: Option<&str>) -> Result<String, String> {
    if sheet_names.is_empty() {
        return Err("workbook contains no sheets".to_string());
    }
    match selector {
        None => Ok(sheet_names[0].clone()),
        Some(sel) => {
            if let Some(exact) = sheet_names.iter().find(|n| n.as_str() == sel) {
                return Ok(exact.clone());
            }
            if let Ok(idx) = sel.parse::<usize>() {
                // Accept 1-based index first, or 0 for first sheet
                let zero_idx = if idx == 0 { 0 } else { idx - 1 };
                if let Some(name) = sheet_names.get(zero_idx) {
                    return Ok(name.clone());
                }
            }
            Err(format!(
                "sheet '{sel}' not found (available: {})",
                sheet_names.join(", ")
            ))
        }
    }
}

pub struct SheetRangeBounds {
    pub sheet_name: String,
    pub range: calamine::Range<Data>,
    pub r1: u32,
    pub c1: u32,
    pub r2: u32,
    pub c2: u32,
    pub empty: bool,
}

pub fn open_sheet_range_bounds(
    bytes: &[u8],
    sheet: Option<&str>,
    range_spec: Option<&str>,
    limit: Option<usize>,
) -> Result<SheetRangeBounds, String> {
    let mut wb = open_workbook_auto_from_rs(Cursor::new(bytes))
        .map_err(|e| format!("failed to open spreadsheet: {e}"))?;
    let names = wb.sheet_names().to_vec();
    let sheet_name = resolve_sheet_name(&names, sheet)?;
    let range = wb
        .worksheet_range(&sheet_name)
        .map_err(|e| format!("failed to read sheet '{sheet_name}': {e}"))?;

    let (start_r, start_c) = range.start().unwrap_or((0, 0));
    let (end_r, end_c) = range.end().unwrap_or((0, 0));
    if range.is_empty() {
        return Ok(SheetRangeBounds {
            sheet_name,
            range,
            r1: 0,
            c1: 0,
            r2: 0,
            c2: 0,
            empty: true,
        });
    }

    let ((r1, c1), (raw_r2, raw_c2)) = match range_spec {
        Some(spec) => parse_a1_range(spec)?,
        None => ((start_r, start_c), (end_r, end_c)),
    };
    let r2 = raw_r2.min(end_r);
    let c2 = raw_c2.min(end_c);
    if r1 > r2 || c1 > c2 {
        return Ok(SheetRangeBounds {
            sheet_name,
            range,
            r1: 0,
            c1: 0,
            r2: 0,
            c2: 0,
            empty: true,
        });
    }
    let total_cells = ((r2 - r1) as u64 + 1).saturating_mul((c2 - c1) as u64 + 1);
    if limit.is_none() && total_cells > MAX_EXCEL_CELLS {
        return Err(format!(
            "requested Excel range ({total_cells} cells) exceeds maximum ({MAX_EXCEL_CELLS} cells); specify --limit or a smaller --range"
        ));
    }

    Ok(SheetRangeBounds {
        sheet_name,
        range,
        r1,
        c1,
        r2,
        c2,
        empty: false,
    })
}

pub fn extract_sheet_rows(
    bytes: &[u8],
    sheet: Option<&str>,
    range_spec: Option<&str>,
    limit: Option<usize>,
) -> Result<(String, Vec<Vec<Data>>), String> {
    let bounds = open_sheet_range_bounds(bytes, sheet, range_spec, limit)?;
    if bounds.empty {
        return Ok((bounds.sheet_name, Vec::new()));
    }

    let mut rows = Vec::new();
    for r in bounds.r1..=bounds.r2 {
        if let Some(max_rows) = limit
            && rows.len() >= max_rows
        {
            break;
        }
        let mut row = Vec::with_capacity((bounds.c2 - bounds.c1 + 1) as usize);
        for c in bounds.c1..=bounds.c2 {
            let cell = bounds
                .range
                .get_value((r, c))
                .cloned()
                .unwrap_or(Data::Empty);
            row.push(cell);
        }
        rows.push(row);
    }
    Ok((bounds.sheet_name, rows))
}

pub fn to_markdown(bytes: &[u8], sheet_filter: Option<&str>) -> Result<String, String> {
    let mut wb = open_workbook_auto_from_rs(Cursor::new(bytes))
        .map_err(|e| format!("failed to open spreadsheet: {e}"))?;
    let names = wb.sheet_names().to_vec();
    let selected: Vec<String> = match sheet_filter {
        Some(sel) => vec![resolve_sheet_name(&names, Some(sel))?],
        None => names,
    };

    let mut out = String::new();
    for (idx, name) in selected.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!("## Sheet: {name}\n\n"));
        let range = wb
            .worksheet_range(name)
            .map_err(|e| format!("failed to read sheet '{name}': {e}"))?;
        if range.is_empty() {
            out.push_str("_(empty sheet)_\n");
            continue;
        }
        let str_rows: Vec<Vec<String>> = range
            .rows()
            .map(|r| r.iter().map(data_to_string).collect())
            .collect();
        out.push_str(&format_md_table(&str_rows));
    }
    Ok(out)
}

enum RowView<'a> {
    Slice(&'a [Data]),
    SubRange {
        range: &'a calamine::Range<Data>,
        row: u32,
        c1: u32,
        cols: usize,
    },
}

impl<'a> RowView<'a> {
    fn len(&self) -> usize {
        match self {
            RowView::Slice(s) => s.len(),
            RowView::SubRange { cols, .. } => *cols,
        }
    }

    fn get(&self, col_offset: usize) -> &Data {
        static EMPTY: Data = Data::Empty;
        match self {
            RowView::Slice(s) => s.get(col_offset).unwrap_or(&EMPTY),
            RowView::SubRange { range, row, c1, .. } => range
                .get_value((*row, *c1 + col_offset as u32))
                .unwrap_or(&EMPTY),
        }
    }
}

fn for_each_range_row(
    range: &calamine::Range<Data>,
    range_spec: Option<&str>,
    limit: Option<usize>,
    mut on_row: impl FnMut(RowView<'_>) -> Result<(), String>,
) -> Result<(), String> {
    if range.is_empty() {
        return Ok(());
    }
    let (start_r, start_c) = range.start().unwrap_or((0, 0));
    let (end_r, end_c) = range.end().unwrap_or((0, 0));
    let ((r1, c1), (raw_r2, raw_c2)) = match range_spec {
        Some(spec) => parse_a1_range(spec)?,
        None => ((start_r, start_c), (end_r, end_c)),
    };
    let r2 = raw_r2.min(end_r);
    let c2 = raw_c2.min(end_c);
    if r1 > r2 || c1 > c2 {
        return Ok(());
    }
    let total_cells = ((r2 - r1) as u64 + 1).saturating_mul((c2 - c1) as u64 + 1);
    if limit.is_none() && total_cells > MAX_EXCEL_CELLS {
        return Err(format!(
            "requested Excel range ({total_cells} cells) exceeds maximum ({MAX_EXCEL_CELLS} cells); specify --limit or a smaller --range"
        ));
    }

    let max_rows = limit.unwrap_or(usize::MAX);
    if r1 == start_r && c1 == start_c && r2 == end_r && c2 == end_c {
        for row_slice in range.rows().take(max_rows) {
            on_row(RowView::Slice(row_slice))?;
        }
    } else {
        let cols = (c2 - c1 + 1) as usize;
        for (emitted, r) in (r1..=r2).enumerate() {
            if emitted >= max_rows {
                break;
            }
            on_row(RowView::SubRange {
                range,
                row: r,
                c1,
                cols,
            })?;
        }
    }
    Ok(())
}

fn write_streaming_range<W: Write>(
    range: &calamine::Range<Data>,
    range_spec: Option<&str>,
    limit: Option<usize>,
    format: &str,
    no_header: bool,
    wtr: &mut W,
) -> Result<(), String> {
    let map_io = |e: io::Error| {
        if e.kind() == io::ErrorKind::BrokenPipe {
            String::new()
        } else {
            format!("output write error: {e}")
        }
    };
    match format {
        "csv" | "tsv" => {
            let delimiter = if format == "tsv" { b'\t' } else { b',' };
            let mut csv_wtr = csv::WriterBuilder::new()
                .delimiter(delimiter)
                .from_writer(wtr);
            let mut fields: Vec<String> = Vec::new();
            for_each_range_row(range, range_spec, limit, |row| {
                fields.clear();
                for c in 0..row.len() {
                    fields.push(data_to_string(row.get(c)));
                }
                csv_wtr
                    .write_record(&fields)
                    .map_err(|e| format!("csv write error: {e}"))
            })?;
            csv_wtr
                .flush()
                .map_err(|e| format!("csv flush error: {e}"))?;
        }
        "md" | "markdown" => {
            let mut row_idx = 0usize;
            for_each_range_row(range, range_spec, limit, |row| {
                let cols = row.len();
                if cols == 0 {
                    return Ok(());
                }
                wtr.write_all(b"|").map_err(map_io)?;
                for c in 0..cols {
                    let val = md_escape_cell(&data_to_string(row.get(c)));
                    write!(wtr, " {val} |").map_err(map_io)?;
                }
                wtr.write_all(b"\n").map_err(map_io)?;
                if row_idx == 0 {
                    wtr.write_all(b"|").map_err(map_io)?;
                    for _ in 0..cols {
                        wtr.write_all(b" --- |").map_err(map_io)?;
                    }
                    wtr.write_all(b"\n").map_err(map_io)?;
                }
                row_idx += 1;
                Ok(())
            })?;
        }
        "json" | "jsonl" | "ndjson" => {
            let jsonl = format != "json";
            let mut headers: Option<Vec<String>> = None;
            let mut item_count = 0usize;
            for_each_range_row(range, range_spec, limit, |row| {
                let item = if no_header {
                    let vals: Vec<serde_json::Value> =
                        (0..row.len()).map(|c| data_to_json(row.get(c))).collect();
                    serde_json::Value::Array(vals)
                } else if headers.is_none() {
                    let hdrs: Vec<String> = (0..row.len())
                        .map(|i| {
                            let s = data_to_string(row.get(i));
                            if s.is_empty() {
                                col_to_letters(i as u32)
                            } else {
                                s
                            }
                        })
                        .collect();
                    headers = Some(hdrs);
                    return Ok(());
                } else {
                    let hdrs = headers.as_ref().unwrap();
                    let mut obj = serde_json::Map::with_capacity(hdrs.len());
                    for (i, h) in hdrs.iter().enumerate() {
                        let val = if i < row.len() {
                            data_to_json(row.get(i))
                        } else {
                            serde_json::Value::Null
                        };
                        obj.insert(h.clone(), val);
                    }
                    serde_json::Value::Object(obj)
                };

                if jsonl {
                    serde_json::to_writer(&mut *wtr, &item).map_err(|e| e.to_string())?;
                    wtr.write_all(b"\n").map_err(map_io)?;
                } else {
                    if item_count == 0 {
                        wtr.write_all(b"[\n").map_err(map_io)?;
                    } else {
                        wtr.write_all(b",\n").map_err(map_io)?;
                    }
                    let pretty =
                        serde_json::to_string_pretty(&item).map_err(|e| e.to_string())?;
                    for (li, line) in pretty.lines().enumerate() {
                        if li > 0 {
                            wtr.write_all(b"\n").map_err(map_io)?;
                        }
                        wtr.write_all(b"  ").map_err(map_io)?;
                        wtr.write_all(line.as_bytes()).map_err(map_io)?;
                    }
                }
                item_count += 1;
                Ok(())
            })?;
            if !jsonl {
                if item_count == 0 {
                    wtr.write_all(b"[]\n").map_err(map_io)?;
                } else {
                    wtr.write_all(b"\n]\n").map_err(map_io)?;
                }
            }
        }
        other => return Err(format!("xlsx read: unsupported format '{other}'")),
    }
    Ok(())
}

enum CellVal<'a> {
    Bool(bool),
    Num(f64),
    Formula(&'a str),
    Str(&'a str),
}

fn write_ws_cell(
    ws: &mut rust_xlsxwriter::Worksheet,
    row: u32,
    col: u16,
    val: CellVal<'_>,
    fmt: Option<&Format>,
) -> Result<(), String> {
    let res = match (val, fmt) {
        (CellVal::Bool(b), Some(f)) => ws.write_boolean_with_format(row, col, b, f).map(|_| ()),
        (CellVal::Bool(b), None) => ws.write_boolean(row, col, b).map(|_| ()),
        (CellVal::Num(n), Some(f)) => ws.write_number_with_format(row, col, n, f).map(|_| ()),
        (CellVal::Num(n), None) => ws.write_number(row, col, n).map(|_| ()),
        (CellVal::Formula(s), Some(f)) => {
            ws.write_formula_with_format(row, col, Formula::new(s), f).map(|_| ())
        }
        (CellVal::Formula(s), None) => ws.write_formula(row, col, Formula::new(s)).map(|_| ()),
        (CellVal::Str(s), Some(f)) => ws.write_string_with_format(row, col, s, f).map(|_| ()),
        (CellVal::Str(s), None) => ws.write_string(row, col, s).map(|_| ()),
    };
    res.map_err(|e| format!("failed to write cell ({row},{col}): {e}"))
}

fn write_cell_typed(
    ws: &mut rust_xlsxwriter::Worksheet,
    row: u32,
    col: u16,
    val: &serde_json::Value,
    fmt: Option<&Format>,
) -> Result<(), String> {
    match val {
        serde_json::Value::Null => Ok(()),
        serde_json::Value::Bool(b) => write_ws_cell(ws, row, col, CellVal::Bool(*b), fmt),
        serde_json::Value::Number(n) => match n.as_f64() {
            Some(f) => write_ws_cell(ws, row, col, CellVal::Num(f), fmt),
            None => write_ws_cell(ws, row, col, CellVal::Str(&n.to_string()), None),
        },
        serde_json::Value::String(s) if s.starts_with('=') && s.len() > 1 => {
            write_ws_cell(ws, row, col, CellVal::Formula(s), fmt)
        }
        serde_json::Value::String(s) => write_ws_cell(ws, row, col, CellVal::Str(s), fmt),
        other => write_ws_cell(ws, row, col, CellVal::Str(&other.to_string()), None),
    }
}

fn parse_csv_scalar(s: &str) -> serde_json::Value {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return serde_json::Value::String(String::new());
    }
    if trimmed.starts_with('=') {
        return serde_json::Value::String(trimmed.to_string());
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return serde_json::Value::Bool(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return serde_json::Value::Bool(false);
    }
    if let Ok(i) = trimmed.parse::<i64>() {
        // Avoid stripping leading zeros like "00123"
        if !trimmed.starts_with('0') || trimmed == "0" {
            return serde_json::Value::from(i);
        }
    }
    if let Ok(f) = trimmed.parse::<f64>()
        && f.is_finite()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return serde_json::Value::Number(num);
    }
    serde_json::Value::String(s.to_string())
}

fn write_sheet_from_json_value(
    wb: &mut Workbook,
    sheet_name: &str,
    data: &serde_json::Value,
    header_bold: bool,
    autofit: bool,
) -> Result<(), String> {
    let ws = wb
        .add_worksheet()
        .set_name(sheet_name)
        .map_err(|e| format!("invalid sheet name '{sheet_name}': {e}"))?;
    let bold_fmt = Format::new().set_bold();
    let hdr_fmt = if header_bold { Some(&bold_fmt) } else { None };

    let arr = data
        .as_array()
        .ok_or_else(|| format!("sheet '{sheet_name}' data must be a JSON array"))?;
    if arr.is_empty() {
        return Ok(());
    }

    if arr[0].is_object() {
        // Array of objects: preserve key order from first object + any extra keys
        let mut headers: Vec<String> = Vec::new();
        for item in arr {
            if let Some(obj) = item.as_object() {
                for k in obj.keys() {
                    if !headers.contains(k) {
                        headers.push(k.clone());
                    }
                }
            }
        }
        for (c, h) in headers.iter().enumerate() {
            write_cell_typed(ws, 0, c as u16, &serde_json::Value::String(h.clone()), hdr_fmt)?;
        }
        for (r_idx, item) in arr.iter().enumerate() {
            if let Some(obj) = item.as_object() {
                for (c, h) in headers.iter().enumerate() {
                    if let Some(val) = obj.get(h) {
                        write_cell_typed(ws, (r_idx + 1) as u32, c as u16, val, None)?;
                    }
                }
            }
        }
    } else {
        // Array of arrays
        for (r_idx, row) in arr.iter().enumerate() {
            if let Some(cells) = row.as_array() {
                let row_fmt = if r_idx == 0 { hdr_fmt } else { None };
                for (c_idx, val) in cells.iter().enumerate() {
                    write_cell_typed(ws, r_idx as u32, c_idx as u16, val, row_fmt)?;
                }
            }
        }
    }

    if autofit {
        ws.autofit();
    }
    Ok(())
}

pub fn create_xlsx_from_input(
    input_bytes: &[u8],
    input_path: &str,
    sheet_name: &str,
    header_bold: bool,
    autofit: bool,
) -> Result<Vec<u8>, String> {
    let mut wb = Workbook::new();
    let trimmed = std::str::from_utf8(input_bytes)
        .map_err(|e| format!("input must be UTF-8 CSV or JSON: {e}"))?
        .trim();

    let is_json = input_path.ends_with(".json")
        || trimmed.starts_with('[')
        || trimmed.starts_with('{');

    if is_json {
        let val: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON input: {e}"))?;
        if let Some(obj) = val.as_object() {
            if let Some(sheets_obj) = obj.get("sheets").and_then(|v| v.as_object()) {
                for (name, sheet_data) in sheets_obj {
                    write_sheet_from_json_value(&mut wb, name, sheet_data, header_bold, autofit)?;
                }
            } else {
                // Single object -> treat as 1-row table
                let arr = serde_json::Value::Array(vec![val]);
                write_sheet_from_json_value(&mut wb, sheet_name, &arr, header_bold, autofit)?;
            }
        } else {
            write_sheet_from_json_value(&mut wb, sheet_name, &val, header_bold, autofit)?;
        }
    } else {
        // CSV input
        let mut rdr = csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(Cursor::new(input_bytes));
        let ws = wb
            .add_worksheet()
            .set_name(sheet_name)
            .map_err(|e| format!("invalid sheet name '{sheet_name}': {e}"))?;
        let bold_fmt = Format::new().set_bold();
        let hdr_fmt = if header_bold { Some(&bold_fmt) } else { None };
        for (r_idx, record) in rdr.records().enumerate() {
            let rec = record.map_err(|e| format!("CSV parse error at row {}: {e}", r_idx + 1))?;
            let row_fmt = if r_idx == 0 { hdr_fmt } else { None };
            for (c_idx, field) in rec.iter().enumerate() {
                let val = if r_idx == 0 {
                    serde_json::Value::String(field.to_string())
                } else {
                    parse_csv_scalar(field)
                };
                write_cell_typed(ws, r_idx as u32, c_idx as u16, &val, row_fmt)?;
            }
        }
        if autofit {
            ws.autofit();
        }
    }

    wb.save_to_buffer()
        .map_err(|e| format!("failed to serialize xlsx: {e}"))
}

#[derive(Debug, Clone)]
enum CellPatch {
    Value(String),
    Formula(String),
}

/// Patch an existing `.xlsx` archive in place (preserving original styles/formatting) for
/// `--set Sheet!A1=val`, `--formula Sheet!B1==SUM(...)`, `--add-sheet`, and `--del-sheet`.
/// Decompresses only the modified XML parts and raw-copies all untouched ZIP entries.
fn edit_xlsx_bytes(
    xlsx_bytes: &[u8],
    sets: &[(Option<String>, String, CellPatch)],
    add_sheets: &[String],
    del_sheets: &[String],
) -> Result<Vec<u8>, String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(xlsx_bytes))
        .map_err(|e| format!("failed to open archive: {e}"))?;

    // Parse only workbook.xml and workbook.xml.rels to map sheet names -> zip paths
    let mut wb_xml = read_zip_entry(&mut archive, "xl/workbook.xml")
        .ok_or_else(|| "invalid xlsx: missing xl/workbook.xml".to_string())?;
    let mut rels_xml = read_zip_entry(&mut archive, "xl/_rels/workbook.xml.rels")
        .ok_or_else(|| "invalid xlsx: missing xl/_rels/workbook.xml.rels".to_string())?;

    let mut rel_targets: std::collections::HashMap<String, String> = parse_rels(&rels_xml)?
        .into_iter()
        .map(|(id, (_, target))| (id, target))
        .collect();
    let mut sheet_entries = parse_workbook_sheets(&wb_xml)?;

    let mut modified: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut deleted: HashSet<String> = HashSet::new();

    // Handle --del-sheet
    if !del_sheets.is_empty() {
        for del_name in del_sheets {
            if let Some(pos) = sheet_entries.iter().position(|s| &s.name == del_name) {
                let removed = sheet_entries.remove(pos);
                if let Some(target) = rel_targets.get(&removed.rel_id) {
                    let full_path = normalize_xl_target(target);
                    deleted.insert(full_path);
                }
            } else {
                return Err(format!("cannot delete missing sheet '{del_name}'"));
            }
        }
        if sheet_entries.is_empty() {
            return Err("cannot delete all sheets from workbook".to_string());
        }
        wb_xml = rewrite_workbook_xml_sheets(&wb_xml, &sheet_entries)?;
        modified.insert("xl/workbook.xml".to_string(), wb_xml.clone());
    }

    // Handle --add-sheet
    if !add_sheets.is_empty() {
        let mut max_sheet_id = sheet_entries.iter().map(|s| s.sheet_id).max().unwrap_or(0);
        let mut next_rel_num = rel_targets
            .keys()
            .filter_map(|k| k.strip_prefix("rId").and_then(|n| n.parse::<u32>().ok()))
            .max()
            .unwrap_or(0);
        let mut next_sheet_file_num = 0u32;
        for i in 0..archive.len() {
            if let Ok(f) = archive.by_index_raw(i)
                && let Ok(name) = f.name()
                && let Some(n) = name
                    .strip_prefix("xl/worksheets/sheet")
                    .and_then(|s| s.strip_suffix(".xml"))
                    .and_then(|n| n.parse::<u32>().ok())
            {
                next_sheet_file_num = next_sheet_file_num.max(n);
            }
        }

        let mut added_rels: Vec<(String, String)> = Vec::new();
        let mut added_overrides: Vec<String> = Vec::new();

        for name in add_sheets {
            if sheet_entries.iter().any(|s| &s.name == name) {
                return Err(format!("sheet '{name}' already exists"));
            }
            max_sheet_id += 1;
            next_rel_num += 1;
            next_sheet_file_num += 1;
            let rel_id = format!("rId{next_rel_num}");
            let target = format!("worksheets/sheet{next_sheet_file_num}.xml");
            let full_path = format!("xl/{target}");
            sheet_entries.push(SheetXmlRef {
                name: name.clone(),
                sheet_id: max_sheet_id,
                rel_id: rel_id.clone(),
            });
            rel_targets.insert(rel_id.clone(), target.clone());
            added_rels.push((rel_id, target));
            added_overrides.push(format!("/{full_path}"));
            let empty_sheet = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData/></worksheet>"#;
            deleted.remove(&full_path);
            modified.insert(full_path, empty_sheet.to_vec());
        }

        wb_xml = rewrite_workbook_xml_sheets(&wb_xml, &sheet_entries)?;
        modified.insert("xl/workbook.xml".to_string(), wb_xml);
        rels_xml = append_rels_entries(&rels_xml, &added_rels)?;
        modified.insert("xl/_rels/workbook.xml.rels".to_string(), rels_xml);
        if let Some(ct_now) = read_zip_entry(&mut archive, "[Content_Types].xml") {
            modified.insert(
                "[Content_Types].xml".to_string(),
                append_content_type_sheets(&ct_now, &added_overrides)?,
            );
        }
    }

    // Group cell patches by target sheet XML path
    let mut patches_by_path: BTreeMap<String, Vec<(u32, u32, String, CellPatch)>> = BTreeMap::new();
    for (sheet_opt, cell_ref, patch) in sets {
        let target_sheet = match sheet_opt {
            Some(name) => sheet_entries
                .iter()
                .find(|s| &s.name == name)
                .ok_or_else(|| format!("sheet '{name}' not found in workbook"))?,
            None => sheet_entries
                .first()
                .ok_or_else(|| "workbook has no sheets".to_string())?,
        };
        let rel_target = rel_targets
            .get(&target_sheet.rel_id)
            .ok_or_else(|| format!("missing rel target for sheet '{}'", target_sheet.name))?;
        let full_path = normalize_xl_target(rel_target);
        let (r, c) = parse_a1_ref(cell_ref)?;
        let normalized_ref = format!("{}{}", col_to_letters(c), r + 1);
        patches_by_path
            .entry(full_path)
            .or_default()
            .push((r + 1, c, normalized_ref, patch.clone()));
    }

    for (path, sheet_patches) in patches_by_path {
        let patched = if let Some(existing) = modified.get(&path) {
            patch_worksheet_xml(existing, &sheet_patches)?
        } else {
            let sheet_xml = read_zip_entry(&mut archive, &path)
                .ok_or_else(|| format!("worksheet XML '{path}' missing in xlsx"))?;
            patch_worksheet_xml(&sheet_xml, &sheet_patches)?
        };
        modified.insert(path, patched);
    }

    // Write output ZIP, raw-copying untouched entries without decompression/recompression
    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut out_cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for i in 0..archive.len() {
            let raw = archive.by_index_raw(i).map_err(|e| e.to_string())?;
            if raw.is_dir() {
                continue;
            }
            let name = raw.name().map(|c| c.into_owned()).unwrap_or_default();
            if deleted.contains(&name) {
                continue;
            }
            if let Some(new_data) = modified.remove(&name) {
                drop(raw);
                zw.start_file(name, options).map_err(|e| e.to_string())?;
                zw.write_all(&new_data).map_err(|e| e.to_string())?;
            } else {
                zw.raw_copy_file(raw).map_err(|e| e.to_string())?;
            }
        }
        for (name, new_data) in modified {
            zw.start_file(name, options).map_err(|e| e.to_string())?;
            zw.write_all(&new_data).map_err(|e| e.to_string())?;
        }
        zw.finish().map_err(|e| e.to_string())?;
    }
    Ok(out_cursor.into_inner())
}

#[derive(Debug, Clone)]
struct SheetXmlRef {
    name: String,
    sheet_id: u32,
    rel_id: String,
}

fn normalize_xl_target(target: &str) -> String {
    let t = target.trim_start_matches('/');
    if t.starts_with("xl/") {
        t.to_string()
    } else {
        format!("xl/{t}")
    }
}

fn parse_workbook_sheets(xml: &[u8]) -> Result<Vec<SheetXmlRef>, String> {
    let mut rdr = XmlReader::from_reader(xml);
    let mut buf = Vec::new();
    let mut sheets = Vec::new();
    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) if e.local_name().as_ref() == "sheet" => {
                let name = xml_attr(&e, "name").unwrap_or_default();
                let sheet_id = xml_attr(&e, "sheetId")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let rel_id = xml_attr(&e, "id").unwrap_or_default();
                if !name.is_empty() && !rel_id.is_empty() {
                    sheets.push(SheetXmlRef {
                        name,
                        sheet_id,
                        rel_id,
                    });
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("workbook xml parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(sheets)
}

fn rewrite_workbook_xml_sheets(xml: &[u8], sheets: &[SheetXmlRef]) -> Result<Vec<u8>, String> {
    rewrite_xml_section(xml, "sheets", true, |wtr| {
        for s in sheets {
            let sid = s.sheet_id.to_string();
            write_empty_xml_el(
                wtr,
                "sheet",
                &[
                    ("name", s.name.as_str()),
                    ("sheetId", sid.as_str()),
                    ("r:id", s.rel_id.as_str()),
                ],
            )?;
        }
        Ok(())
    })
}

fn append_rels_entries(xml: &[u8], added: &[(String, String)]) -> Result<Vec<u8>, String> {
    rewrite_xml_section(xml, "Relationships", false, |wtr| {
        for (id, target) in added {
            write_empty_xml_el(
                wtr,
                "Relationship",
                &[
                    ("Id", id.as_str()),
                    (
                        "Type",
                        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet",
                    ),
                    ("Target", target.as_str()),
                ],
            )?;
        }
        Ok(())
    })
}

fn append_content_type_sheets(xml: &[u8], part_names: &[String]) -> Result<Vec<u8>, String> {
    rewrite_xml_section(xml, "Types", false, |wtr| {
        for part in part_names {
            write_empty_xml_el(
                wtr,
                "Override",
                &[
                    ("PartName", part.as_str()),
                    (
                        "ContentType",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
                    ),
                ],
            )?;
        }
        Ok(())
    })
}

fn write_patched_cell(
    wtr: &mut XmlWriter<Cursor<Vec<u8>>>,
    cell_ref: &str,
    patch: &CellPatch,
) -> Result<(), String> {
    let (cell_type, tags, text): (Option<&str>, &[&str], &str) = match patch {
        CellPatch::Formula(expr) => (None, &["f"], expr.strip_prefix('=').unwrap_or(expr)),
        CellPatch::Value(raw) => {
            let t = raw.trim();
            if t.parse::<f64>().is_ok_and(f64::is_finite)
                && (!t.starts_with('0') || t == "0" || t.starts_with("0."))
            {
                (None, &["v"], t)
            } else if raw.eq_ignore_ascii_case("true") || raw.eq_ignore_ascii_case("false") {
                let b = if raw.eq_ignore_ascii_case("true") { "1" } else { "0" };
                (Some("b"), &["v"], b)
            } else {
                (Some("inlineStr"), &["is", "t"], raw.as_str())
            }
        }
    };
    let mut c_el = BytesStart::new("c");
    c_el.push_attribute(("r", cell_ref));
    if let Some(ct) = cell_type {
        c_el.push_attribute(("t", ct));
    }
    wtr.write_event(Event::Start(c_el)).map_err(|e| e.to_string())?;
    for &tag in tags {
        wtr.write_event(Event::Start(BytesStart::new(tag)))
            .map_err(|e| e.to_string())?;
    }
    wtr.write_event(Event::Text(BytesText::new(text)))
        .map_err(|e| e.to_string())?;
    for &tag in tags.iter().rev() {
        wtr.write_event(Event::End(BytesEnd::new(tag)))
            .map_err(|e| e.to_string())?;
    }
    wtr.write_event(Event::End(BytesEnd::new("c")))
        .map_err(|e| e.to_string())
}

/// Patch cells inside `xl/worksheets/sheetN.xml`, inserting missing rows/cells in ascending order.
fn patch_worksheet_xml(
    xml: &[u8],
    patches: &[(u32, u32, String, CellPatch)],
) -> Result<Vec<u8>, String> {
    // Map row_1based -> BTreeMap<col_0based, (cell_ref, CellPatch)>
    let mut pending: BTreeMap<u32, BTreeMap<u32, (String, CellPatch)>> = BTreeMap::new();
    for (r1, c0, rref, p) in patches {
        pending
            .entry(*r1)
            .or_default()
            .insert(*c0, (rref.clone(), p.clone()));
    }

    let mut rdr = XmlReader::from_reader(xml);
    let mut wtr = XmlWriter::new(Cursor::new(Vec::new()));
    let mut buf = Vec::new();
    let mut current_row: Option<u32> = None;
    let mut skip_cell_depth: usize = 0;

    let flush_rows_before = |wtr: &mut XmlWriter<Cursor<Vec<u8>>>,
                             pending: &mut BTreeMap<u32, BTreeMap<u32, (String, CellPatch)>>,
                             limit_row: u32|
     -> Result<(), String> {
        let keys: Vec<u32> = pending.range(..limit_row).map(|(k, _)| *k).collect();
        for rk in keys {
            if let Some(cells) = pending.remove(&rk) {
                let mut row_el = BytesStart::new("row");
                let r_str = rk.to_string();
                row_el.push_attribute(("r", r_str.as_str()));
                wtr.write_event(Event::Start(row_el))
                    .map_err(|e| e.to_string())?;
                for (_col, (cref, patch)) in cells {
                    write_patched_cell(wtr, &cref, &patch)?;
                }
                wtr.write_event(Event::End(BytesEnd::new("row")))
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    };

    loop {
        match rdr.read_event_into(&mut buf) {
            Ok(Event::Empty(e)) if e.local_name().as_ref() == "sheetData" => {
                wtr.write_event(Event::Start(BytesStart::new("sheetData")))
                    .map_err(|e| e.to_string())?;
                flush_rows_before(&mut wtr, &mut pending, u32::MAX)?;
                wtr.write_event(Event::End(BytesEnd::new("sheetData")))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::Start(e)) if e.local_name().as_ref() == "row" && skip_cell_depth == 0 => {
                if let Some(rn) = xml_attr(&e, "r").and_then(|s| s.parse::<u32>().ok()) {
                    flush_rows_before(&mut wtr, &mut pending, rn)?;
                    current_row = Some(rn);
                }
                wtr.write_event(Event::Start(e.into_owned()))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::End(e)) if e.local_name().as_ref() == "row" && skip_cell_depth == 0 => {
                if let Some(rn) = current_row.take()
                    && let Some(rem_cells) = pending.remove(&rn)
                {
                    for (_col, (cref, patch)) in rem_cells {
                        write_patched_cell(&mut wtr, &cref, &patch)?;
                    }
                }
                wtr.write_event(Event::End(e.into_owned()))
                    .map_err(|e| e.to_string())?;
            }
            Ok(ev @ (Event::Start(_) | Event::Empty(_))) if skip_cell_depth == 0 => {
                let (e, is_start) = match &ev {
                    Event::Start(e) => (e, true),
                    Event::Empty(e) => (e, false),
                    _ => unreachable!(),
                };
                if e.local_name().as_ref() == "c" {
                    let cref_attr = xml_attr(e, "r");
                    if let (Some(rn), Some(cref)) = (current_row, cref_attr.as_deref())
                        && let Ok((_r0, c0)) = parse_a1_ref(cref)
                        && let Some(row_map) = pending.get_mut(&rn)
                    {
                        let before_cols: Vec<u32> = row_map.range(..c0).map(|(k, _)| *k).collect();
                        for ck in before_cols {
                            if let Some((pc, pp)) = row_map.remove(&ck) {
                                write_patched_cell(&mut wtr, &pc, &pp)?;
                            }
                        }
                        if let Some((pc, pp)) = row_map.remove(&c0) {
                            write_patched_cell(&mut wtr, &pc, &pp)?;
                            if is_start {
                                skip_cell_depth = 1;
                            }
                            buf.clear();
                            continue;
                        }
                    }
                }
                wtr.write_event(ev.into_owned()).map_err(|e| e.to_string())?;
            }
            Ok(Event::End(e)) if e.local_name().as_ref() == "sheetData" && skip_cell_depth == 0 => {
                flush_rows_before(&mut wtr, &mut pending, u32::MAX)?;
                wtr.write_event(Event::End(e.into_owned()))
                    .map_err(|e| e.to_string())?;
            }
            Ok(Event::Start(_)) if skip_cell_depth > 0 => {
                skip_cell_depth += 1;
            }
            Ok(Event::End(_)) if skip_cell_depth > 0 => {
                skip_cell_depth -= 1;
            }
            Ok(Event::Eof) => break,
            Ok(ev) => {
                if skip_cell_depth == 0 {
                    wtr.write_event(ev.into_owned()).map_err(|e| e.to_string())?;
                }
            }
            Err(e) => return Err(format!("worksheet patch error: {e}")),
        }
        buf.clear();
    }
    Ok(wtr.into_inner().into_inner())
}

fn parse_cell_assignment(raw: &str, is_formula: bool) -> Result<(Option<String>, String, CellPatch), String> {
    let (lhs, rhs) = raw
        .split_once('=')
        .ok_or_else(|| format!("expected [Sheet!]Cell=Value, got '{raw}'"))?;
    let (sheet, cell) = match lhs.split_once('!') {
        Some((s, c)) => (Some(s.trim().trim_matches('\'').to_string()), c.trim().to_string()),
        None => (None, lhs.trim().to_string()),
    };
    let patch = if is_formula {
        CellPatch::Formula(rhs.to_string())
    } else {
        CellPatch::Value(rhs.to_string())
    };
    Ok((sheet, cell, patch))
}

const HELP_TEXT: &str = "Usage: xlsx <subcommand> [options]\n\n\
         Subcommands:\n\
         \x20 info  <file> [--json]\n\
         \x20 read  <file> [--sheet <name|idx>] [--range A1:F50] [--format csv|tsv|md|json|jsonl] [--no-header] [--limit N] [-o <out>]\n\
         \x20 write <out.xlsx> --from <in.csv|in.json|-> [--sheet Name] [--header-bold] [--autofit]\n\
         \x20 edit  <in.xlsx> -o <out.xlsx> [--set [Sheet!]Cell=Val] [--formula [Sheet!]Cell==EXPR] [--add-sheet Name] [--del-sheet Name]\n\
         \x20 merge <a.xlsx> <b.xlsx> ... -o <out.xlsx> [--mode sheets|rows] [--sheet Name]\n\
         \x20 split <in.xlsx> -o <out_dir> [--by sheets | --by-col <name|idx>] [--sheet Name]\n\n\
         Classic aliases: xlsx2csv <file> [-s <sheet>] [-o <out>], xls2csv <file> [-s <sheet>] [-o <out>]\n";

pub fn print_help() {
    let _ = write_text_output(None, HELP_TEXT);
}

pub fn run_xlsx(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print_help();
        return Ok(0);
    }
    match args[0].as_str() {
        "info" => run_info(&args[1..]),
        "read" => run_read(&args[1..]),
        "write" => run_write(&args[1..]),
        "edit" => run_edit(&args[1..]),
        "merge" => run_merge(&args[1..]),
        "split" => run_split(&args[1..]),
        other => Err(format!("xlsx: unknown subcommand '{other}' (try 'xlsx --help')")),
    }
}

pub fn run_xlsx2csv(args: &[String]) -> Result<i32, String> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        write_text_output(
            None,
            "Usage: xlsx2csv [-s|--sheet <name|idx>] [-o <out.csv>] <file>\n",
        )?;
        return Ok(0);
    }
    run_read(args)
}

pub(crate) fn run_info_from_bytes(bytes: &[u8], fmt: &str, json: bool) -> Result<i32, String> {
    let info = inspect_workbook(bytes, fmt)?;
    if json {
        write_json_output(None, &info)?;
    } else {
        let mut out = format!("Format: {}\nSheets: {}\n", info.format, info.sheet_count);
        for (idx, s) in info.sheets.iter().enumerate() {
            out.push_str(&format!(
                "  {}. {} ({} rows x {} cols)\n",
                idx + 1,
                s.name,
                s.rows,
                s.cols
            ));
            if !s.headers.is_empty() {
                out.push_str(&format!("     Headers: {}\n", s.headers.join(", ")));
            }
        }
        write_text_output(None, &out)?;
    }
    Ok(0)
}

fn run_info(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "xlsx info", help: "Usage: xlsx info <file> [--json]\n",
        pos path: req("missing input file"),
        flag Long("json") => json,
    );
    let bytes = read_input_bytes(&path)?;
    let fmt = crate::detect::detect_format(&bytes, Some(&path)).as_str();
    run_info_from_bytes(&bytes, fmt, json)
}

fn run_read(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "xlsx read", help: HELP_TEXT,
        pos path: req("missing input file"),
        opt Short('s') | Long("sheet") => sheet: opt,
        opt Short('r') | Long("range") => range_spec: opt,
        opt Short('f') | Long("format") => format: lower = "csv",
        flag Long("no-header") => no_header,
        opt Long("limit") => limit: parse_opt(usize),
        opt Short('o') | Long("output") => out: opt,
    );
    if !matches!(
        format.as_str(),
        "csv" | "tsv" | "md" | "markdown" | "json" | "jsonl" | "ndjson"
    ) {
        return Err(format!("xlsx read: unsupported format '{format}'"));
    }
    let bytes = read_input_bytes(&path)?;
    let mut wb = open_workbook_auto_from_rs(Cursor::new(bytes.as_slice()))
        .map_err(|e| format!("failed to open spreadsheet: {e}"))?;
    let names = wb.sheet_names().to_vec();
    let sheet_name = resolve_sheet_name(&names, sheet.as_deref())?;
    let range = wb
        .worksheet_range(&sheet_name)
        .map_err(|e| format!("failed to read sheet '{sheet_name}': {e}"))?;
    drop(wb);
    drop(bytes);

    match out.as_deref() {
        Some(p) if p != "-" => {
            let mut wtr = create_buffered_file(p)?;
            write_streaming_range(
                &range,
                range_spec.as_deref(),
                limit,
                &format,
                no_header,
                &mut wtr,
            )?;
            wtr.flush()
                .map_err(|e| format!("failed to flush '{p}': {e}"))?;
        }
        _ => {
            let stdout = io::stdout();
            let mut wtr = BufWriter::new(stdout.lock());
            if let Err(err) = write_streaming_range(
                &range,
                range_spec.as_deref(),
                limit,
                &format,
                no_header,
                &mut wtr,
            ) && !err.is_empty()
            {
                return Err(err);
            }
            let _ = wtr.flush();
        }
    }
    Ok(0)
}

fn run_write(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "xlsx write", help: HELP_TEXT,
        pos_or Short('o') | Long("output") => dest: req("missing output .xlsx path"),
        opt Long("from") | Short('i') => from_path: opt,
        opt Short('s') | Long("sheet") => sheet: str = "Sheet1",
        flag Long("header-bold") => header_bold,
        flag Long("autofit") => autofit,
    );
    let src = from_path.as_deref().unwrap_or("-");
    let input_bytes = read_input_bytes(src)?;
    let xlsx_bytes = create_xlsx_from_input(&input_bytes, src, &sheet, header_bold, autofit)?;
    write_bytes_output(Some(&dest), &xlsx_bytes)?;
    Ok(0)
}

fn run_edit(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "xlsx edit", help: HELP_TEXT,
        pos src: req("missing input .xlsx path"),
        opt Short('o') | Long("output") => out_path: opt,
        opt Long("set") => raw_sets: multi,
        opt Long("formula") => raw_formulas: multi,
        opt Long("add-sheet") => add_sheets: multi,
        opt Long("del-sheet") => del_sheets: multi,
    );
    let mut sets = Vec::with_capacity(raw_sets.len() + raw_formulas.len());
    for raw in &raw_sets {
        sets.push(parse_cell_assignment(raw, false)?);
    }
    for raw in &raw_formulas {
        sets.push(parse_cell_assignment(raw, true)?);
    }
    let dest = out_path.unwrap_or_else(|| src.clone());
    let patched = edit_xlsx_bytes(&read_input_bytes(&src)?, &sets, &add_sheets, &del_sheets)?;
    write_bytes_output(Some(&dest), &patched)?;
    Ok(0)
}

fn write_data_cell(
    ws: &mut rust_xlsxwriter::Worksheet,
    r: u32,
    c: u16,
    cell: &Data,
    fmt: Option<&Format>,
) -> Result<(), String> {
    match cell {
        Data::Empty => Ok(()),
        Data::Int(i) => write_ws_cell(ws, r, c, CellVal::Num(*i as f64), fmt),
        Data::Float(f) => write_ws_cell(ws, r, c, CellVal::Num(*f), fmt),
        Data::Bool(b) => write_ws_cell(ws, r, c, CellVal::Bool(*b), fmt),
        _ => write_ws_cell(ws, r, c, CellVal::Str(&data_to_string(cell)), fmt),
    }
}

fn write_data_row(
    ws: &mut rust_xlsxwriter::Worksheet,
    r: u32,
    row: &[Data],
    fmt: Option<&Format>,
) -> Result<(), String> {
    for (c_idx, cell) in row.iter().enumerate() {
        write_data_cell(ws, r, c_idx as u16, cell, fmt)?;
    }
    Ok(())
}

fn save_workbook_to_path(wb: &mut Workbook, out_path: &str) -> Result<(), String> {
    if out_path == "-" {
        let bytes = wb.save_to_buffer().map_err(|e| e.to_string())?;
        write_bytes_output(None, &bytes)
    } else {
        if let Some(parent) = Path::new(out_path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
        }
        wb.save(out_path)
            .map_err(|e| format!("failed to save '{out_path}': {e}"))
    }
}

fn sanitize_sheet_name(raw: &str, used: &mut Vec<String>) -> String {
    let mut base: String = raw
        .chars()
        .map(|c| if matches!(c, '\\' | '/' | '?' | '*' | '[' | ']' | ':') { '_' } else { c })
        .take(28)
        .collect();
    if base.is_empty() {
        base = "Sheet".to_string();
    }
    let mut cand = base.clone();
    let mut idx = 2usize;
    while used.iter().any(|u| u.eq_ignore_ascii_case(&cand)) {
        let suffix = format!("_{idx}");
        let max_base = 31usize.saturating_sub(suffix.len());
        cand = format!("{}{}", base.chars().take(max_base).collect::<String>(), suffix);
        idx += 1;
    }
    used.push(cand.clone());
    cand
}

fn sanitize_filename_part(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "untitled".to_string()
    } else {
        cleaned
    }
}

fn append_wb_for_merge(
    bytes: &[u8],
    mode_rows: bool,
    sheet_selector: Option<&str>,
    out_wb: &mut Workbook,
    used_names: &mut Vec<String>,
    first_hdr: &mut Option<Vec<String>>,
    next_row: &mut u32,
    sheet_count: &mut usize,
    bold: &Format,
) -> Result<(), String> {
    let mut wb = open_workbook_auto_from_rs(Cursor::new(bytes))
        .map_err(|e| format!("failed to open spreadsheet: {e}"))?;
    let names = wb.sheet_names().to_vec();

    if mode_rows {
        let sheet_name = resolve_sheet_name(&names, sheet_selector)?;
        let range = wb
            .worksheet_range(&sheet_name)
            .map_err(|e| format!("failed to read sheet '{sheet_name}': {e}"))?;
        if range.is_empty() {
            return Ok(());
        }
        let (h, w) = range.get_size();
        let total_cells = (h as u64).saturating_mul(w as u64);
        if total_cells > MAX_EXCEL_CELLS {
            return Err(format!(
                "requested Excel range ({total_cells} cells) exceeds maximum ({MAX_EXCEL_CELLS} cells)"
            ));
        }
        let ws = out_wb
            .worksheets_mut()
            .first_mut()
            .ok_or_else(|| "internal error: missing merged worksheet".to_string())?;
        let mut row_iter = range.rows();
        if let Some(first_row) = row_iter.next() {
            let cur_hdr: Vec<String> = first_row.iter().map(data_to_string).collect();
            let skip_hdr = first_hdr.as_ref().is_some_and(|hdr| hdr == &cur_hdr);
            if first_hdr.is_none() {
                *first_hdr = Some(cur_hdr);
                write_data_row(ws, *next_row, first_row, Some(bold))?;
                *next_row += 1;
            } else if !skip_hdr {
                write_data_row(ws, *next_row, first_row, None)?;
                *next_row += 1;
            }
            for row in row_iter {
                write_data_row(ws, *next_row, row, None)?;
                *next_row += 1;
            }
        }
    } else {
        for name in names {
            let Ok(range) = wb.worksheet_range(&name) else {
                continue;
            };
            let unique_name = sanitize_sheet_name(&name, used_names);
            let ws = out_wb.add_worksheet();
            ws.set_name(&unique_name).map_err(|e| e.to_string())?;
            for (r_idx, row) in range.rows().enumerate() {
                write_data_row(ws, r_idx as u32, row, None)?;
            }
            *sheet_count += 1;
        }
    }
    Ok(())
}

/// Merge multiple spreadsheets either by combining sheets (`mode = "sheets"`) or stacking rows (`mode = "rows"`).
pub fn merge_workbooks(
    inputs: &[Vec<u8>],
    mode: &str,
    sheet_selector: Option<&str>,
) -> Result<(Vec<u8>, usize), String> {
    if inputs.is_empty() {
        return Err("xlsx merge: at least one input workbook is required".to_string());
    }
    let mode_rows = mode.eq_ignore_ascii_case("rows");
    let mut out_wb = Workbook::new();
    if mode_rows {
        out_wb
            .add_worksheet()
            .set_name(sheet_selector.unwrap_or("Merged"))
            .map_err(|e| e.to_string())?;
    }
    let bold = Format::new().set_bold();
    let mut used_names = Vec::new();
    let mut first_hdr: Option<Vec<String>> = None;
    let mut next_row = 0u32;
    let mut sheet_count = 0usize;

    for bytes in inputs {
        append_wb_for_merge(
            bytes,
            mode_rows,
            sheet_selector,
            &mut out_wb,
            &mut used_names,
            &mut first_hdr,
            &mut next_row,
            &mut sheet_count,
            &bold,
        )?;
    }

    let out_bytes = out_wb.save_to_buffer().map_err(|e| e.to_string())?;
    let count = if mode_rows { next_row as usize } else { sheet_count };
    Ok((out_bytes, count))
}

/// Merge multiple spreadsheet files one at a time directly into `rust_xlsxwriter::Workbook`
/// without pre-loading all input files into memory.
pub fn merge_workbook_files(
    inputs: &[String],
    output: &str,
    mode: &str,
    sheet_selector: Option<&str>,
) -> Result<usize, String> {
    if inputs.is_empty() {
        return Err("xlsx merge: at least one input workbook is required".to_string());
    }
    let mode_rows = mode.eq_ignore_ascii_case("rows");
    let mut out_wb = Workbook::new();
    if mode_rows {
        out_wb
            .add_worksheet()
            .set_name(sheet_selector.unwrap_or("Merged"))
            .map_err(|e| e.to_string())?;
    }
    let bold = Format::new().set_bold();
    let mut used_names = Vec::new();
    let mut first_hdr: Option<Vec<String>> = None;
    let mut next_row = 0u32;
    let mut sheet_count = 0usize;

    for path in inputs {
        let bytes = read_input_bytes(path)?;
        append_wb_for_merge(
            &bytes,
            mode_rows,
            sheet_selector,
            &mut out_wb,
            &mut used_names,
            &mut first_hdr,
            &mut next_row,
            &mut sheet_count,
            &bold,
        )?;
    }

    save_workbook_to_path(&mut out_wb, output)?;
    Ok(if mode_rows { next_row as usize } else { sheet_count })
}

/// Split a spreadsheet into multiple `.xlsx` files inside `out_dir`, either one file per sheet
/// (`by_col = None`) or grouped by a column name / 0-based index (`by_col = Some(...)`).
pub fn split_workbook(
    bytes: &[u8],
    out_dir: &str,
    by_col: Option<&str>,
    sheet_selector: Option<&str>,
) -> Result<Vec<String>, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("failed to create '{out_dir}': {e}"))?;
    let mut created = Vec::new();

    let mut wb = open_workbook_auto_from_rs(Cursor::new(bytes))
        .map_err(|e| format!("failed to open spreadsheet: {e}"))?;
    let names = wb.sheet_names().to_vec();

    if let Some(col_spec) = by_col {
        let sheet_name = resolve_sheet_name(&names, sheet_selector)?;
        let range = wb
            .worksheet_range(&sheet_name)
            .map_err(|e| format!("failed to read sheet '{sheet_name}': {e}"))?;
        let (h, w) = range.get_size();
        let total_cells = (h as u64).saturating_mul(w as u64);
        if total_cells > MAX_EXCEL_CELLS {
            return Err(format!(
                "requested Excel range ({total_cells} cells) exceeds maximum ({MAX_EXCEL_CELLS} cells)"
            ));
        }
        if h < 2 {
            return Err("xlsx split --by-col: worksheet must contain a header and at least one data row".to_string());
        }
        let mut row_iter = range.rows();
        let header = row_iter.next().unwrap();
        let col_idx = if let Ok(i) = col_spec.parse::<usize>() {
            if i < header.len() {
                i
            } else {
                return Err(format!("column index {i} out of range (0..{})", header.len()));
            }
        } else {
            header
                .iter()
                .position(|c| data_to_string(c).eq_ignore_ascii_case(col_spec))
                .ok_or_else(|| format!("column '{col_spec}' not found in header"))?
        };

        // Group by row index instead of cloning every row's Data cells.
        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (offset, row) in row_iter.enumerate() {
            let key = row.get(col_idx).map(data_to_string).unwrap_or_default();
            groups.entry(key).or_default().push(offset + 1);
        }

        let bold = Format::new().set_bold();
        for (key, row_indices) in groups {
            let mut out_wb = Workbook::new();
            let ws = out_wb.add_worksheet();
            write_data_row(ws, 0, header, Some(&bold))?;
            for (out_r, &src_r) in row_indices.iter().enumerate() {
                let target_r = (out_r + 1) as u32;
                for c in 0..w {
                    if let Some(cell) = range.get((src_r, c)) {
                        write_data_cell(ws, target_r, c as u16, cell, None)?;
                    }
                }
            }
            let dest = format!(
                "{}/{}.xlsx",
                out_dir.trim_end_matches('/'),
                sanitize_filename_part(&key)
            );
            save_workbook_to_path(&mut out_wb, &dest)?;
            created.push(dest);
        }
        return Ok(created);
    }

    for name in names {
        let Ok(range) = wb.worksheet_range(&name) else {
            continue;
        };
        let mut out_wb = Workbook::new();
        let ws = out_wb.add_worksheet();
        let _ = ws.set_name(&name);
        for (r_idx, row) in range.rows().enumerate() {
            write_data_row(ws, r_idx as u32, row, None)?;
        }
        let dest = format!(
            "{}/{}.xlsx",
            out_dir.trim_end_matches('/'),
            sanitize_filename_part(&name)
        );
        save_workbook_to_path(&mut out_wb, &dest)?;
        created.push(dest);
    }
    Ok(created)
}

fn run_merge(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "xlsx merge",
        help: "Usage: xlsx merge <a.xlsx> <b.xlsx> ... -o <out.xlsx> [--mode sheets|rows] [--sheet Name]\n",
        pos inputs: multi("missing input files"),
        opt Short('o') | Long("output") => output: req("missing -o <output>"),
        opt Long("mode") => mode: lower = "sheets",
        opt Short('s') | Long("sheet") => sheet: opt,
    );
    merge_workbook_files(&inputs, &output, &mode, sheet.as_deref())?;
    Ok(0)
}

fn run_split(args: &[String]) -> Result<i32, String> {
    crate::parse_cli!(args, "xlsx split",
        help: "Usage: xlsx split <in.xlsx> -o <out_dir> [--by sheets | --by-col <name|idx>] [--sheet Name]\n",
        pos src: req("missing input .xlsx path"),
        opt Short('o') | Long("output") => dir: req("missing -o <out_dir>"),
        opt Long("by-col") => by_col: opt,
        on_val Long("by") => |v| if !v.eq_ignore_ascii_case("sheets") { by_col = Some(v); },
        opt Short('s') | Long("sheet") => sheet: opt,
    );
    let files = split_workbook(&read_input_bytes(&src)?, &dir, by_col.as_deref(), sheet.as_deref())?;
    let listing: String = files.iter().map(|f| format!("{f}\n")).collect();
    write_text_output(None, &listing)?;
    Ok(0)
}
