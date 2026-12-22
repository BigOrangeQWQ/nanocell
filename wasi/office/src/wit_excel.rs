crate::define_wit_component!(
    EMBEDDED_EXCEL_WIT_SOURCE,
    ExcelWitComponent,
    "excel-exports",
    "wit/excel.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::excel as wit;
#[cfg(target_os = "wasi")]
use crate::util::{wit_read, wit_read_all, wit_write_len};

crate::impl_wit_from!(crate::excel::SheetInfo => wit::SheetInfo | s {
    name, rows: s.rows as u32, cols: s.cols as u32, headers,
});

crate::impl_wit_from!(crate::excel::WorkbookInfo => wit::WorkbookInfo | w {
    format,
    sheet_count: w.sheet_count as u32,
    sheets: w.sheets.into_iter().map(Into::into).collect(),
});

#[cfg(target_os = "wasi")]
impl wit::Guest for ExcelWitComponent {
    async fn info(path: String) -> Result<wit::WorkbookInfo, String> {
        let bytes = wit_read(&path)?;
        let fmt = crate::detect::detect_format(&bytes, Some(&path));
        Ok(crate::excel::inspect_workbook(&bytes, fmt.as_str())?.into())
    }

    async fn read_rows(
        path: String,
        sheet: Option<String>,
        range: Option<String>,
        limit: Option<u32>,
    ) -> Result<wit::SheetRows, String> {
        let (sname, rows) = crate::excel::extract_sheet_rows(
            &wit_read(&path)?,
            sheet.as_deref(),
            range.as_deref(),
            limit.map(|n| n as usize),
        )?;
        Ok(wit::SheetRows {
            sheet: sname,
            rows: rows
                .iter()
                .map(|r| r.iter().map(crate::excel::data_to_string).collect())
                .collect(),
        })
    }

    async fn to_markdown(path: String, sheet: Option<String>) -> Result<String, String> {
        crate::excel::to_markdown(&wit_read(&path)?, sheet.as_deref())
    }

    async fn create_from_csv(
        output: String,
        csv_text: String,
        sheet_name: Option<String>,
        header_bold: bool,
    ) -> Result<u64, String> {
        let xlsx = crate::excel::create_xlsx_from_input(
            csv_text.as_bytes(),
            "input.csv",
            sheet_name.as_deref().unwrap_or("Sheet1"),
            header_bold,
            true,
        )?;
        wit_write_len(&output, &xlsx)
    }

    async fn merge(
        inputs: Vec<String>,
        output: String,
        mode: Option<String>,
        sheet: Option<String>,
    ) -> Result<u32, String> {
        let (merged, count) = crate::excel::merge_workbooks(
            &wit_read_all(&inputs)?,
            mode.as_deref().unwrap_or("sheets"),
            sheet.as_deref(),
        )?;
        wit_write_len(&output, &merged)?;
        Ok(count as u32)
    }

    async fn split(
        path: String,
        out_dir: String,
        by_col: Option<String>,
        sheet: Option<String>,
    ) -> Result<Vec<String>, String> {
        crate::excel::split_workbook(&wit_read(&path)?, &out_dir, by_col.as_deref(), sheet.as_deref())
    }
}
