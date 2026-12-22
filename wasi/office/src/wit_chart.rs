crate::define_wit_component!(
    EMBEDDED_CHART_WIT_SOURCE,
    ChartWitComponent,
    "chart-exports",
    "wit/chart.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::chart as wit;

#[cfg(target_os = "wasi")]
impl wit::Guest for ChartWitComponent {
    async fn render_svg(
        kind: String,
        labels: Vec<String>,
        series: Vec<wit::DataSeries>,
        title: Option<String>,
        width: Option<u32>,
        height: Option<u32>,
    ) -> Result<String, String> {
        let data = crate::chart::ChartData {
            labels,
            series: series
                .into_iter()
                .map(|s| crate::chart::ChartSeries {
                    name: s.name,
                    values: s.values,
                })
                .collect(),
        };
        crate::chart::render_svg_chart(
            &kind,
            &data,
            title.as_deref(),
            width.unwrap_or(720),
            height.unwrap_or(420),
        )
    }

    async fn render_from_file(
        kind: String,
        input_path: String,
        output_path: String,
        title: Option<String>,
        x_col: Option<String>,
        y_cols: Option<String>,
        width: Option<u32>,
        height: Option<u32>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&input_path)?;
        let svg = crate::chart::render_chart_from_bytes(
            &kind,
            &bytes,
            x_col.as_deref(),
            y_cols.as_deref(),
            title.as_deref(),
            width.unwrap_or(720),
            height.unwrap_or(420),
        )?;
        crate::util::write_text_output(Some(&output_path), &svg)?;
        Ok(svg.len() as u64)
    }
}
