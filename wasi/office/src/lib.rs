pub mod detect;
pub mod util;

#[cfg(any(feature = "docconv", feature = "html"))]
pub mod docconv;

#[cfg(any(feature = "excel", feature = "docx", feature = "pptx"))]
pub mod ooxml_common;

#[cfg(feature = "excel")]
pub mod excel;

#[cfg(feature = "excel")]
pub mod wit_excel;

#[cfg(feature = "docx")]
pub mod docx;

#[cfg(feature = "docx")]
pub mod wit_docx;

#[cfg(feature = "pptx")]
pub mod pptx;

#[cfg(feature = "pptx")]
pub mod wit_pptx;

#[cfg(any(feature = "docx", feature = "pptx"))]
pub mod legacy;

#[cfg(feature = "pdf")]
pub mod pdf;

#[cfg(feature = "pdf")]
pub mod wit_pdf;

#[cfg(feature = "all")]
pub mod office;

#[cfg(feature = "all")]
pub mod wit_office;

#[cfg(feature = "email")]
pub mod email;

#[cfg(feature = "email")]
pub mod wit_email;

#[cfg(feature = "ical")]
pub mod ical;

#[cfg(feature = "ical")]
pub mod wit_ical;

#[cfg(feature = "chart")]
pub mod chart;

#[cfg(feature = "chart")]
pub mod wit_chart;

#[cfg(feature = "img")]
pub mod img;

#[cfg(feature = "img")]
pub mod wit_image;

#[cfg(feature = "svg-raster")]
pub mod svg_raster;

#[cfg(feature = "render")]
pub mod render;

#[cfg(feature = "render")]
pub mod wit_render;

#[cfg(feature = "diagram")]
pub mod diagram;

#[cfg(feature = "diagram")]
pub mod wit_diagram;

#[cfg(all(test, feature = "all"))]
mod tests;
