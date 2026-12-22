pub mod detect;
pub mod util;

#[cfg(any(feature = "docx", feature = "pptx"))]
pub mod ooxml_common;

#[cfg(feature = "excel")]
pub mod excel;

#[cfg(feature = "docx")]
pub mod docx;

#[cfg(feature = "pptx")]
pub mod pptx;

#[cfg(any(feature = "docx", feature = "pptx"))]
pub mod legacy;

#[cfg(feature = "pdf")]
pub mod pdf;

#[cfg(feature = "pdf")]
pub mod wit_pdf;

#[cfg(feature = "all")]
pub mod office;

#[cfg(all(test, feature = "all"))]
mod tests;
