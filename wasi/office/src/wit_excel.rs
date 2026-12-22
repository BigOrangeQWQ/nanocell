#[cfg(target_os = "wasi")]
#[unsafe(link_section = "nanocell:wit-source")]
#[used]
static EMBEDDED_EXCEL_WIT_SOURCE: [u8; include_bytes!("../wit/excel.wit").len()] =
    *include_bytes!("../wit/excel.wit");

#[cfg(target_os = "wasi")]
pub mod bindings {
    wit_bindgen::generate!({
        world: "excel-exports",
        path: "wit/excel.wit",
        pub_export_macro: true,
    });
}

#[cfg(target_os = "wasi")]
pub struct ExcelWitComponent;

#[cfg(target_os = "wasi")]
impl bindings::exports::nanocell::office::excel::Guest for ExcelWitComponent {
    async fn info(
        path: String,
    ) -> Result<bindings::exports::nanocell::office::excel::WorkbookInfo, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let fmt = crate::detect::detect_format(&bytes, Some(&path));
        let info = crate::excel::inspect_workbook(&bytes, fmt.as_str())?;
        Ok(bindings::exports::nanocell::office::excel::WorkbookInfo {
            format: info.format,
            sheet_count: info.sheet_count as u32,
            sheets: info
                .sheets
                .into_iter()
                .map(|s| bindings::exports::nanocell::office::excel::SheetInfo {
                    name: s.name,
                    rows: s.rows as u32,
                    cols: s.cols as u32,
                    headers: s.headers,
                })
                .collect(),
        })
    }

    async fn read_rows(
        path: String,
        sheet: Option<String>,
        range: Option<String>,
        limit: Option<u32>,
    ) -> Result<bindings::exports::nanocell::office::excel::SheetRows, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let (sname, rows) = crate::excel::extract_sheet_rows(
            &bytes,
            sheet.as_deref(),
            range.as_deref(),
            limit.map(|n| n as usize),
        )?;
        let str_rows = rows
            .into_iter()
            .map(|r| {
                r.into_iter()
                    .map(|cell| match cell {
                        calamine::Data::Empty => String::new(),
                        calamine::Data::String(s) => s,
                        calamine::Data::Int(i) => i.to_string(),
                        calamine::Data::Float(f) => {
                            if f.fract() == 0.0 && f.abs() < 1e15 {
                                format!("{}", f as i64)
                            } else {
                                f.to_string()
                            }
                        }
                        calamine::Data::Bool(b) => if b { "true" } else { "false" }.to_string(),
                        other => format!("{other}"),
                    })
                    .collect()
            })
            .collect();
        Ok(bindings::exports::nanocell::office::excel::SheetRows {
            sheet: sname,
            rows: str_rows,
        })
    }

    async fn to_markdown(path: String, sheet: Option<String>) -> Result<String, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        crate::excel::to_markdown(&bytes, sheet.as_deref())
    }

    async fn create_from_csv(
        output: String,
        csv_text: String,
        sheet_name: Option<String>,
        header_bold: bool,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let xlsx = crate::excel::create_xlsx_from_input(
            csv_text.as_bytes(),
            "input.csv",
            sheet_name.as_deref().unwrap_or("Sheet1"),
            header_bold,
            true,
        )?;
        crate::util::write_bytes_output(Some(&output), &xlsx)?;
        Ok(xlsx.len() as u64)
    }

    async fn merge(
        inputs: Vec<String>,
        output: String,
        mode: Option<String>,
        sheet: Option<String>,
    ) -> Result<u32, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let mut raw_inputs = Vec::with_capacity(inputs.len());
        for p in &inputs {
            raw_inputs.push(crate::util::read_input_bytes(p)?);
        }
        let (merged, count) = crate::excel::merge_workbooks(
            &raw_inputs,
            mode.as_deref().unwrap_or("sheets"),
            sheet.as_deref(),
        )?;
        crate::util::write_bytes_output(Some(&output), &merged)?;
        Ok(count as u32)
    }

    async fn split(
        path: String,
        out_dir: String,
        by_col: Option<String>,
        sheet: Option<String>,
    ) -> Result<Vec<String>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        crate::excel::split_workbook(&bytes, &out_dir, by_col.as_deref(), sheet.as_deref())
    }
}
