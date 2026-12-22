crate::define_wit_component!(
    EMBEDDED_EXCEL_WIT_SOURCE,
    ExcelWitComponent,
    "excel-exports",
    "wit/excel.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::excel as wit;

#[cfg(target_os = "wasi")]
impl wit::Guest for ExcelWitComponent {
    async fn info(path: String) -> Result<wit::WorkbookInfo, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let fmt = crate::detect::detect_format(&bytes, Some(&path));
        let info = crate::excel::inspect_workbook(&bytes, fmt.as_str())?;
        Ok(wit::WorkbookInfo {
            format: info.format,
            sheet_count: info.sheet_count as u32,
            sheets: info
                .sheets
                .into_iter()
                .map(|s| wit::SheetInfo {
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
    ) -> Result<wit::SheetRows, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let (sname, rows) = crate::excel::extract_sheet_rows(
            &bytes,
            sheet.as_deref(),
            range.as_deref(),
            limit.map(|n| n as usize),
        )?;
        let str_rows = rows
            .iter()
            .map(|r| r.iter().map(crate::excel::data_to_string).collect())
            .collect();
        Ok(wit::SheetRows {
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
        let raw_inputs = crate::util::read_all_inputs(&inputs)?;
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
