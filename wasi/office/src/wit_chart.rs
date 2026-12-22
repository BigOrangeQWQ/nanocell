crate::define_wit_component!(
    EMBEDDED_CHART_WIT_SOURCE,
    ChartWitComponent,
    "chart-exports",
    "wit/chart.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::chart as wit;
#[cfg(target_os = "wasi")]
use crate::util::{wit_read, wit_write_len};

crate::impl_wit_from!(wit::DataSeries => crate::chart::ChartSeries | s { name, values });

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
            series: series.into_iter().map(Into::into).collect(),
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
        let svg = crate::chart::render_chart_from_bytes(
            &kind,
            &wit_read(&input_path)?,
            x_col.as_deref(),
            y_cols.as_deref(),
            title.as_deref(),
            width.unwrap_or(720),
            height.unwrap_or(420),
        )?;
        wit_write_len(&output_path, svg.as_bytes())
    }
}
