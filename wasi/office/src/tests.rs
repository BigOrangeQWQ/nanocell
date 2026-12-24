use std::collections::BTreeMap;
use std::io::{Cursor, Write};

use lopdf::{Dictionary, Document, Object, Stream};

use crate::detect::{OfficeFormat, detect_format};
use crate::docx::{apply_docx_template, create_docx_from_input, inspect_docx, parse_docx};
use crate::ooxml_common::replace_placeholders_in_xml_paragraphs;
use crate::excel::{create_xlsx_from_input, extract_sheet_rows, inspect_workbook, to_markdown as excel_to_md};
use crate::legacy::{extract_legacy_doc_text, parse_legacy_ppt};
use crate::pdf::{create_pdf_from_text, extract_pdf_pages, inspect_pdf, list_form_fields, merge_pdfs};
use crate::pptx::{apply_pptx_template, create_pptx_from_input, inspect_pptx, parse_pptx};
use crate::util::{maybe_decompress, parse_a1_range, parse_range_spec};

/// Construct a valid minimal Word 97–2003 `.doc` OLE2/CFB binary in memory with UTF-16LE text
/// (including CJK characters) to test FIB + CLX + PieceTable (`PlcPcd`) parsing end-to-end.
fn build_synthetic_legacy_doc(text: &str) -> Vec<u8> {
    let utf16_bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let char_count = text.encode_utf16().count() as u32;

    // Layout of WordDocument:
    //   [0..32)     FibBase (wIdent=0xA5EC, flags at 0x0A = 0x0200 -> 1Table)
    //   [32..34)    csw = 0
    //   [34..36)    cslw = 4 (FibRgLw97 with ccpText at index 3 -> offset +12)
    //   [36..52)    FibRgLw97 (16 bytes)
    //   [52..54)    cbRgFcLcb = 34 (34 pairs * 8 bytes = 272 bytes)
    //   [54..326)   FibRgFcLcb (pair 33 at 54 + 33*8 = 318: fcClx=0, lcbClx=clx.len())
    //   [512..)     UTF-16LE text payload
    let text_offset: u32 = 512;

    // Build CLX: clxt=0x02 + lcb(u32) + PlcPcd (cp[0]=0, cp[1]=char_count, Pcd[0] = 8 bytes with fc = text_offset)
    let plc_len: u32 = 4 * 2 + 8; // 16 bytes
    let mut clx = Vec::new();
    clx.push(0x02u8);
    clx.extend_from_slice(&plc_len.to_le_bytes());
    clx.extend_from_slice(&0u32.to_le_bytes());
    clx.extend_from_slice(&char_count.to_le_bytes());
    // 8-byte Pcd: [0..2]=flags, [2..6]=fc (bit 30 = 0 -> UTF-16LE), [6..8]=prm
    clx.extend_from_slice(&0u16.to_le_bytes());
    clx.extend_from_slice(&text_offset.to_le_bytes());
    clx.extend_from_slice(&0u16.to_le_bytes());

    let mut word_doc = vec![0u8; text_offset as usize];
    word_doc[0..2].copy_from_slice(&0xA5ECu16.to_le_bytes());
    word_doc[0x0A..0x0C].copy_from_slice(&0x0200u16.to_le_bytes()); // 1Table
    word_doc[32..34].copy_from_slice(&0u16.to_le_bytes()); // csw = 0
    word_doc[34..36].copy_from_slice(&4u16.to_le_bytes()); // cslw = 4
    word_doc[36 + 12..36 + 16].copy_from_slice(&(char_count as i32).to_le_bytes()); // ccpText
    word_doc[52..54].copy_from_slice(&34u16.to_le_bytes()); // cbRgFcLcb = 34
    let pair33 = 54 + 33 * 8;
    word_doc[pair33..pair33 + 4].copy_from_slice(&0u32.to_le_bytes()); // fcClx = 0
    word_doc[pair33 + 4..pair33 + 8].copy_from_slice(&(clx.len() as u32).to_le_bytes());
    word_doc.extend_from_slice(&utf16_bytes);

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut comp = cfb::CompoundFile::create(&mut cursor).unwrap();
        comp.create_stream("WordDocument")
            .unwrap()
            .write_all(&word_doc)
            .unwrap();
        comp.create_stream("1Table")
            .unwrap()
            .write_all(&clx)
            .unwrap();
        comp.flush().unwrap();
    }
    cursor.into_inner()
}

/// Construct a valid minimal PowerPoint 97–2003 `.ppt` OLE2/CFB binary in memory.
fn build_synthetic_legacy_ppt(slides: &[(&str, Option<&str>)]) -> Vec<u8> {
    fn make_record(ver_inst: u16, rec_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&ver_inst.to_le_bytes());
        out.extend_from_slice(&rec_type.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    let mut slwt_slides_payload = Vec::new();
    let mut slwt_notes_payload = Vec::new();
    for (slide_text, notes_opt) in slides {
        slwt_slides_payload.extend_from_slice(&make_record(0x0000, 0x03F3, &[0u8; 20]));
        let utf16: Vec<u8> = slide_text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        slwt_slides_payload.extend_from_slice(&make_record(0x0000, 0x0FA0, &utf16));

        slwt_notes_payload.extend_from_slice(&make_record(0x0000, 0x03F3, &[0u8; 20]));
        if let Some(n) = notes_opt {
            let n_u16: Vec<u8> = n.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            slwt_notes_payload.extend_from_slice(&make_record(0x0000, 0x0FA0, &n_u16));
        }
    }

    let mut doc_payload = Vec::new();
    // RT_SlideListWithText (0x0FF0), ver=0xF (container), inst=0 (slides) -> 0x000F
    doc_payload.extend_from_slice(&make_record(0x000F, 0x0FF0, &slwt_slides_payload));
    // RT_SlideListWithText (0x0FF0), ver=0xF (container), inst=2 (notes) -> (2 << 4) | 0xF = 0x002F
    doc_payload.extend_from_slice(&make_record(0x002F, 0x0FF0, &slwt_notes_payload));

    let ppt_stream = make_record(0x000F, 0x03E8, &doc_payload);

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut comp = cfb::CompoundFile::create(&mut cursor).unwrap();
        comp.create_stream("PowerPoint Document")
            .unwrap()
            .write_all(&ppt_stream)
            .unwrap();
        comp.flush().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn range_and_a1_parsers() {
    assert_eq!(parse_range_spec("1-3,5,7-", 8).unwrap(), vec![1, 2, 3, 5, 7, 8]);
    assert_eq!(parse_a1_range("B2:D4").unwrap(), ((1, 1), (3, 3)));
    assert_eq!(parse_a1_range("AA1").unwrap(), ((0, 26), (0, 26)));
}

#[test]
fn excel_roundtrip_csv_json_and_md() {
    let csv_in = b"Name,Score,Passed\nAlice,95,true\nBob,88.5,false\n";
    let xlsx = create_xlsx_from_input(csv_in, "scores.csv", "Results", true, true).unwrap();
    assert_eq!(detect_format(&xlsx, None), OfficeFormat::Xlsx);

    let info = inspect_workbook(&xlsx, "xlsx").unwrap();
    assert_eq!(info.sheet_count, 1);
    assert_eq!(info.sheets[0].name, "Results");
    assert_eq!(info.sheets[0].rows, 3);
    assert_eq!(info.sheets[0].headers, vec!["Name", "Score", "Passed"]);

    let (_sheet, rows) = extract_sheet_rows(&xlsx, Some("Results"), Some("A1:C3"), None).unwrap();
    assert_eq!(rows.len(), 3);

    let md = excel_to_md(&xlsx, None).unwrap();
    assert!(md.contains("## Sheet: Results"));
    assert!(md.contains("| Alice | 95 | true |"));
}

#[test]
fn docx_create_read_and_split_run_template() {
    let md = "# Q4 Report\n\nHello {{client}}!\n\n| Item | Amount |\n| --- | --- |\n| Cloud | 1200 |\n";
    let docx = create_docx_from_input(md.as_bytes(), "report.md", Some("Q4")).unwrap();
    assert_eq!(detect_format(&docx, None), OfficeFormat::Docx);

    let info = inspect_docx(&docx).unwrap();
    assert_eq!(info.metadata.title.as_deref(), Some("Q4"));
    assert_eq!(info.table_count, 1);
    assert_eq!(info.headings, vec!["# Q4 Report"]);

    // Verify split-run XML placeholder replacement preserves styling
    let split_xml = r#"<w:p><w:r><w:rPr><w:b/></w:rPr><w:t>{{</w:t></w:r><w:r><w:t>client</w:t></w:r><w:r><w:t>}}</w:t></w:r></w:p>"#;
    let mut vars = BTreeMap::new();
    vars.insert("client".to_string(), "Acme Corp & Co".to_string());
    let patched_xml = replace_placeholders_in_xml_paragraphs(
        split_xml, "<w:p", "</w:p>", "<w:t", "</w:t>", &vars,
    );
    assert!(patched_xml.contains("<w:b/>"));
    assert!(patched_xml.contains("Acme Corp &amp; Co"));

    let filled = apply_docx_template(&docx, &vars).unwrap();
    let parsed = parse_docx(&filled, false).unwrap();
    let rendered = crate::docx::render_docx_markdown(&parsed, false);
    assert!(rendered.contains("Hello Acme Corp & Co!"));
}

#[test]
fn pptx_create_read_notes_and_template_keep_slides() {
    let md = "# Welcome {{team}}\n- Item A\n> Notes: Intro note\n\n---\n\n# Metrics\n- Growth 42%\n> Notes: Mention Q4\n";
    let pptx = create_pptx_from_input(md.as_bytes(), "deck.md").unwrap();
    assert_eq!(detect_format(&pptx, None), OfficeFormat::Pptx);

    let info = inspect_pptx(&pptx).unwrap();
    assert_eq!(info.slide_count, 2);
    assert!(info.slides[0].has_notes);
    assert_eq!(info.slides[1].title.as_deref(), Some("Metrics"));

    let mut vars = BTreeMap::new();
    vars.insert("team".to_string(), "Nanocell".to_string());
    let filled = apply_pptx_template(&pptx, &vars, Some("1")).unwrap();
    let parsed = parse_pptx(&filled, None).unwrap();
    assert_eq!(parsed.slides.len(), 1);
    assert_eq!(parsed.slides[0].title.as_deref(), Some("Welcome Nanocell"));
    assert_eq!(parsed.slides[0].notes.as_deref(), Some("Intro note"));
}

#[test]
fn legacy_doc_and_ppt_binary_parsing() {
    let doc_bytes = build_synthetic_legacy_doc("Hello Legacy Word\r中文段落测试\r");
    assert_eq!(detect_format(&doc_bytes, None), OfficeFormat::Doc);
    let extracted = extract_legacy_doc_text(&doc_bytes).unwrap();
    assert!(extracted.contains("Hello Legacy Word"));
    assert!(extracted.contains("中文段落测试"));

    let ppt_bytes = build_synthetic_legacy_ppt(&[
        ("Slide One Title\rBullet 1", Some("Speaker note 1")),
        ("第二页中文标题", None),
    ]);
    assert_eq!(detect_format(&ppt_bytes, None), OfficeFormat::Ppt);
    let parsed = parse_legacy_ppt(&ppt_bytes, None).unwrap();
    assert_eq!(parsed.slide_count, 2);
    assert_eq!(parsed.slides[0].paragraphs, vec!["Slide One Title", "Bullet 1"]);
    assert_eq!(parsed.slides[0].notes.as_deref(), Some("Speaker note 1"));
    assert_eq!(parsed.slides[1].paragraphs, vec!["第二页中文标题"]);
}

#[test]
fn pdf_create_info_text_merge_and_form() {
    let pdf1 = create_pdf_from_text("# First Doc\n\nAlpha line one.", Some("Doc One")).unwrap();
    let pdf2 = create_pdf_from_text("# Second Doc\n\nBeta line two.", Some("Doc Two")).unwrap();
    assert_eq!(detect_format(&pdf1, None), OfficeFormat::Pdf);

    let info1 = inspect_pdf(&pdf1).unwrap();
    assert_eq!(info1.pages, 1);
    assert_eq!(info1.metadata.title.as_deref(), Some("Doc One"));

    let pages1 = extract_pdf_pages(&pdf1, None).unwrap();
    assert!(pages1[0].text.contains("Alpha line one."));

    let merged = merge_pdfs(&[pdf1, pdf2]).unwrap();
    let info_m = inspect_pdf(&merged).unwrap();
    assert_eq!(info_m.pages, 2);
    let pages_m = extract_pdf_pages(&merged, Some("2")).unwrap();
    assert_eq!(pages_m.len(), 1);
    assert!(pages_m[0].text.contains("Beta line two."));

    // Verify AcroForm listing on a PDF with a text field
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let content_id = doc.add_object(Stream::new(Dictionary::new(), Vec::new()));
    let field_id = doc.add_object(Dictionary::from_iter(vec![
        ("FT", Object::Name(b"Tx".to_vec())),
        ("T", Object::string_literal("customer")),
        ("V", Object::string_literal("Alice")),
    ]));
    let page_id = doc.add_object(Dictionary::from_iter(vec![
        ("Type", Object::Name(b"Page".to_vec())),
        ("Parent", Object::Reference(pages_id)),
        ("MediaBox", Object::Array(vec![0.into(), 0.into(), 200.into(), 200.into()])),
        ("Contents", Object::Reference(content_id)),
    ]));
    doc.objects.insert(
        pages_id,
        Object::Dictionary(Dictionary::from_iter(vec![
            ("Type", Object::Name(b"Pages".to_vec())),
            ("Kids", Object::Array(vec![Object::Reference(page_id)])),
            ("Count", Object::Integer(1)),
        ])),
    );
    let catalog_id = doc.add_object(Dictionary::from_iter(vec![
        ("Type", Object::Name(b"Catalog".to_vec())),
        ("Pages", Object::Reference(pages_id)),
        (
            "AcroForm",
            Object::Dictionary(Dictionary::from_iter(vec![(
                "Fields",
                Object::Array(vec![Object::Reference(field_id)]),
            )])),
        ),
    ]));
    doc.trailer.set("Root", catalog_id);
    let fields = list_form_fields(&doc);
    assert_eq!(fields.len(), 1);
    assert_eq!(fields[0].name, "customer");
    assert_eq!(fields[0].value.as_deref(), Some("Alice"));
}

#[test]
fn transparent_zstd_bzip2_and_gzip_decompression() {
    let payload = b"Hello compressed office bytes";
    // Valid RFC 8878 Zstandard raw-block frame (no external C encoder needed)
    let mut zst_bytes = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
    let block_hdr: u32 = ((payload.len() as u32) << 3) | 0x01; // last_block=1, block_type=0 (raw)
    zst_bytes.extend_from_slice(&block_hdr.to_le_bytes()[..3]);
    zst_bytes.extend_from_slice(payload);
    assert_eq!(maybe_decompress(zst_bytes).unwrap(), payload);

    // Bzip2
    let mut bz_enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
    bz_enc.write_all(payload).unwrap();
    let bz_bytes = bz_enc.finish().unwrap();
    assert_eq!(maybe_decompress(bz_bytes).unwrap(), payload);

    // Gzip
    let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz_enc.write_all(payload).unwrap();
    let gz_bytes = gz_enc.finish().unwrap();
    assert_eq!(maybe_decompress(gz_bytes).unwrap(), payload);
}

#[test]
fn docconv_html_and_rtf_to_markdown() {
    let html = br#"<!DOCTYPE html><html><head><title>Ignored</title><style>body{color:red}</style></head><body><h1>Monthly Brief</h1><p>Hello <b>World</b> &amp; team.</p><table><tr><th>Item</th><th>Qty</th></tr><tr><td>Pen</td><td>10</td></tr></table></body></html>"#;
    let md = crate::docconv::html_to_markdown(html).unwrap();
    assert!(md.contains("# Monthly Brief"), "md was:\n{md}");
    assert!(md.contains("Hello **World** & team."), "md was:\n{md}");
    assert!(md.contains("| Pen | 10 |"), "md was:\n{md}");
    assert!(!md.contains("Ignored"), "head title should be skipped:\n{md}");
    assert!(!md.contains("color:red"), "style should be skipped:\n{md}");

    let rtf = br#"{\rtf1\ansi{\fonttbl{\f0 Arial;}}Hello RTF\par Second line.\par}"#;
    let rtf_md = crate::docconv::rtf_to_markdown(rtf).unwrap();
    assert!(rtf_md.contains("Hello RTF"), "rtf_md was:\n{rtf_md}");
    assert!(rtf_md.contains("Second line."), "rtf_md was:\n{rtf_md}");

    let rtf_styled = br#"{\rtf1\ansi{\fonttbl{\f0 Arial;}}Plain {\b Bold} and {\i Italic}\par}"#;
    let styled_md = crate::docconv::rtf_to_markdown(rtf_styled).unwrap();
    assert!(styled_md.contains("**Bold**"), "styled_md was:\n{styled_md}");
    assert!(styled_md.contains("*Italic*"), "styled_md was:\n{styled_md}");
}

#[cfg(feature = "email")]
#[test]
fn email_eml_roundtrip_rfc2047_and_html_fallback() {
    let eml = crate::email::create_eml_bytes(
        "Alice <alice@acme.com>",
        "bob@acme.com",
        Some("carol@acme.com"),
        "Q4 Invoice",
        "Please find attached.",
        &[("attach.txt".to_string(), b"attached-invoice-data\n".to_vec())],
    );
    let parsed_meta = crate::email::parse_email_bytes(&eml, false).unwrap();
    assert_eq!(parsed_meta.attachments.len(), 1);
    assert_eq!(parsed_meta.attachments[0].filename, "attach.txt");
    assert_eq!(parsed_meta.attachments[0].size, b"attached-invoice-data\n".len());
    assert!(parsed_meta.attachments[0].data.is_empty());

    let parsed = crate::email::parse_email_bytes(&eml, true).unwrap();
    assert_eq!(parsed.format, "eml");
    assert_eq!(parsed.from, "Alice <alice@acme.com>");
    assert_eq!(parsed.to, "bob@acme.com");
    assert_eq!(parsed.cc.as_deref(), Some("carol@acme.com"));
    assert_eq!(parsed.subject, "Q4 Invoice");
    assert_eq!(parsed.text_body, "Please find attached.");
    assert_eq!(parsed.attachments.len(), 1);
    assert_eq!(parsed.attachments[0].filename, "attach.txt");
    assert_eq!(parsed.attachments[0].data, b"attached-invoice-data\n");

    let md = crate::email::email_to_markdown(&parsed);
    assert!(md.contains("# Q4 Invoice"));

    // RFC 2047 UTF-8 Base64 subject + HTML-only body
    let raw_html_eml = concat!(
        "From: =?UTF-8?B?5byg5LiJ?= <zhang@example.com>\r\n",
        "To: bob@example.com\r\n",
        "Subject: =?UTF-8?B?5rWL6K+V6YKu5Lu2?=\r\n",
        "Content-Type: text/html; charset=utf-8\r\n",
        "\r\n",
        "<h1>Report</h1><p>Hello <b>Bob</b></p>\r\n",
    );
    let parsed2 = crate::email::parse_email_bytes(raw_html_eml.as_bytes(), false).unwrap();
    assert_eq!(parsed2.subject, "测试邮件");
    assert!(parsed2.from.contains("张三"));
    assert!(parsed2.text_body.contains("# Report"));
    assert!(parsed2.text_body.contains("Hello **Bob**"));
}

#[cfg(feature = "ical")]
#[test]
fn ical_and_vcf_calcard_parsing() {
    let ics = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "BEGIN:VEVENT",
        "UID:1",
        "SUMMARY:Design Sync",
        "DTSTART:20261222T100000Z",
        "DTEND:20261222T110000Z",
        "ATTENDEE:mailto:alice@example.com",
        "END:VEVENT",
        "BEGIN:VEVENT",
        "UID:2",
        "SUMMARY:Client Call",
        "DTSTART:20261222T103000Z",
        "DTEND:20261222T113000Z",
        "END:VEVENT",
        "END:VCALENDAR",
    ]
    .join("\r\n");

    let events = crate::ical::parse_ics(ics.as_bytes()).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].summary, "Design Sync");
    assert_eq!(events[0].start, "20261222T100000Z");
    assert_eq!(events[0].end.as_deref(), Some("20261222T110000Z"));
    assert_eq!(events[0].attendees, vec!["alice@example.com"]);

    let conflicts = crate::ical::detect_conflicts(&events);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].first_summary, "Design Sync");
    assert_eq!(conflicts[0].second_summary, "Client Call");

    let created = crate::ical::create_ics_event(
        "Launch Review",
        "20261223T090000Z",
        Some("20261223T100000Z"),
        Some("Room A"),
        Some("Final check"),
        &["dev@example.com".to_string()],
    );
    let reparsed = crate::ical::parse_ics(created.as_bytes()).unwrap();
    assert_eq!(reparsed.len(), 1);
    assert_eq!(reparsed[0].summary, "Launch Review");
    assert_eq!(reparsed[0].location.as_deref(), Some("Room A"));
    assert_eq!(reparsed[0].attendees, vec!["dev@example.com"]);

    let vcf = [
        "BEGIN:VCARD",
        "VERSION:3.0",
        "FN:Alice Zhang",
        "ORG:Acme Labs;R&D",
        "TITLE:Staff Engineer",
        "EMAIL:alice@example.com",
        "TEL:+1-555-0100",
        "END:VCARD",
        "BEGIN:VCARD",
        "VERSION:3.0",
        "FN:Alice Duplicate",
        "EMAIL:ALICE@EXAMPLE.COM",
        "END:VCARD",
        "BEGIN:VCARD",
        "VERSION:3.0",
        "FN:Bob Li",
        "EMAIL:bob@example.com",
        "END:VCARD",
    ]
    .join("\r\n");

    let contacts = crate::ical::parse_vcf(vcf.as_bytes()).unwrap();
    assert_eq!(contacts.len(), 3);
    assert_eq!(contacts[0].full_name, "Alice Zhang");
    assert_eq!(contacts[0].org.as_deref(), Some("Acme Labs; R&D"));
    assert_eq!(contacts[0].title.as_deref(), Some("Staff Engineer"));
    assert_eq!(contacts[0].phones, vec!["+1-555-0100"]);

    let deduped = crate::ical::dedup_vcards(contacts);
    assert_eq!(deduped.len(), 2);
    let csv = crate::ical::vcards_to_csv(&deduped).unwrap();
    assert!(csv.contains("Alice Zhang"));
    assert!(!csv.contains("Alice Duplicate"));
    assert!(csv.contains("Bob Li"));
}

#[cfg(feature = "img")]
#[test]
fn pdf_watermark_stamp_and_image_transforms() {
    // Generate a small PNG via QR encoder and exercise resize/crop/rotate/convert + img2pdf
    let png = crate::img::generate_qr_png("https://nanocell.dev", 64).unwrap();
    let info = crate::img::inspect_image(&png).unwrap();
    assert_eq!(info.format, "png");
    assert!(info.width >= 32 && info.height >= 32);

    let resized = crate::img::resize_image_bytes(&png, "out.png", Some(32), Some(32), true, 85).unwrap();
    assert_eq!(crate::img::inspect_image(&resized).unwrap().width, 32);
    let cropped = crate::img::crop_image_bytes(&resized, "c.png", 2, 2, 16, 16, 85).unwrap();
    assert_eq!(crate::img::inspect_image(&cropped).unwrap().width, 16);
    let rotated = crate::img::rotate_image_bytes(&cropped, "r.jpg", 90, 85).unwrap();
    assert_eq!(crate::img::inspect_image(&rotated).unwrap().format, "jpeg");

    // img2pdf -> inspect + watermark + stamp (both PNG & JPEG)
    let img_pdf = crate::img::images_to_pdf_bytes(&[resized.clone()]).unwrap();
    assert_eq!(inspect_pdf(&img_pdf).unwrap().pages, 1);

    let base_pdf = create_pdf_from_text("# Contract\n\nBody text.", Some("Contract")).unwrap();
    let wm_pdf = crate::pdf::watermark_pdf(&base_pdf, "CONFIDENTIAL", None, 0.25, 45.0, 36.0, "#888888").unwrap();
    assert_eq!(inspect_pdf(&wm_pdf).unwrap().pages, 1);
    let pages = extract_pdf_pages(&wm_pdf, None).unwrap();
    assert!(pages[0].text.contains("Body text."));
    assert!(pages[0].text.contains("CONFIDENTIAL"));

    let stamped = crate::pdf::stamp_pdf(&wm_pdf, &resized, None, 100.0, 100.0, Some(64.0), None, 0.9).unwrap();
    let doc = Document::load_mem(&stamped).unwrap();
    let first_page = *doc.get_pages().values().next().unwrap();
    let page_imgs = doc.get_page_images(first_page).unwrap();
    assert_eq!(page_imgs.len(), 1);
    assert_eq!(page_imgs[0].width, 32);
}

#[test]
fn excel_merge_rows_and_sheets() {
    let a = create_xlsx_from_input(b"Name,Score\nAlice,95\n", "a.csv", "S1", true, false).unwrap();
    let b = create_xlsx_from_input(b"Name,Score\nBob,88\n", "b.csv", "S1", true, false).unwrap();

    let (merged_rows, row_cnt) = crate::excel::merge_workbooks(&[a.clone(), b.clone()], "rows", None).unwrap();
    assert_eq!(row_cnt, 3); // header + Alice + Bob
    let (_, rows) = extract_sheet_rows(&merged_rows, None, None, None).unwrap();
    assert_eq!(rows.len(), 3);

    let (merged_sheets, sheet_cnt) = crate::excel::merge_workbooks(&[a, b], "sheets", None).unwrap();
    assert_eq!(sheet_cnt, 2);
    assert_eq!(inspect_workbook(&merged_sheets, "xlsx").unwrap().sheet_count, 2);
}

#[cfg(feature = "img")]
#[test]
fn img2pdf_embeds_jpeg_directly_with_dctdecode() {
    let png = crate::img::generate_qr_png("https://nanocell.dev", 64).unwrap();
    let jpg = crate::img::convert_image_bytes(&png, "out.jpg", 85).unwrap();
    let pdf = crate::img::images_to_pdf_bytes(&[jpg.clone()]).unwrap();
    let doc = Document::load_mem(&pdf).unwrap();
    assert_eq!(doc.get_pages().len(), 1);
    let first_page = *doc.get_pages().values().next().unwrap();
    let imgs = doc.get_page_images(first_page).unwrap();
    assert_eq!(imgs.len(), 1);
    assert_eq!(
        imgs[0].filters.as_deref().and_then(|f| f.first()).map(String::as_str),
        Some("DCTDecode")
    );
    assert_eq!(imgs[0].content, jpg.as_slice());
}

#[cfg(feature = "render")]
#[test]
fn render_pdf_streaming_and_direct_jpeg_encoding() {
    let pdf_bytes = create_pdf_from_text("# Hello Render\n\nPage one content.", Some("Render Test")).unwrap();
    let mut opts = crate::render::PdfRenderOptions::default();
    opts.dpi_x = 72.0;
    opts.dpi_y = 72.0;
    opts.format = crate::render::PdfOutputFormat::Jpeg;

    let mut pages_seen = 0usize;
    crate::render::render_pdf_with_callback(
        pdf_bytes,
        None,
        Some(1),
        &opts,
        |total, page_num, w, h, bytes| {
            assert_eq!(total, 1);
            assert_eq!(page_num, 1);
            assert!(w > 0 && h > 0);
            assert!(bytes.starts_with(&[0xFF, 0xD8]));
            pages_seen += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(pages_seen, 1);
}

#[cfg(feature = "svg-raster")]
#[test]
fn svg_raster_zero_copy_fontdb_renders_text() {
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40"><text x="10" y="25" font-size="16">Hello</text></svg>"#;
    let png = crate::svg_raster::rasterize_svg_to_png(svg, &crate::svg_raster::SvgRasterOptions::default()).unwrap();
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
}
