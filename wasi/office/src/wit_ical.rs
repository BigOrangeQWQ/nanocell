crate::define_wit_component!(
    EMBEDDED_ICAL_WIT_SOURCE,
    IcalWitComponent,
    "ical-exports",
    "wit/ical.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::ical as wit;

#[cfg(target_os = "wasi")]
impl wit::Guest for IcalWitComponent {
    async fn list_events(path: String) -> Result<Vec<wit::CalendarEvent>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        Ok(crate::ical::parse_ics(&bytes)?
            .into_iter()
            .map(|e| wit::CalendarEvent {
                uid: e.uid,
                summary: e.summary,
                start: e.start,
                end: e.end,
                location: e.location,
                description: e.description,
                rrule: e.rrule,
                attendees: e.attendees,
            })
            .collect())
    }

    async fn detect_conflicts(path: String) -> Result<Vec<wit::EventConflict>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let events = crate::ical::parse_ics(&bytes)?;
        Ok(crate::ical::detect_conflicts(&events)
            .into_iter()
            .map(|c| wit::EventConflict {
                first_summary: c.first_summary,
                first_start: c.first_start,
                second_summary: c.second_summary,
                second_start: c.second_start,
            })
            .collect())
    }

    async fn create_event(
        output: String,
        summary: String,
        start: String,
        end: Option<String>,
        location: Option<String>,
        attendees: Vec<String>,
    ) -> Result<u64, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let ics = crate::ical::create_ics_event(
            &summary,
            &start,
            end.as_deref(),
            location.as_deref(),
            None,
            &attendees,
        );
        crate::util::write_text_output(Some(&output), &ics)?;
        Ok(ics.len() as u64)
    }

    async fn list_contacts(path: String, dedup: bool) -> Result<Vec<wit::Contact>, String> {
        nanocell_wasi_init_cwd::init_cwd();
        let bytes = crate::util::read_input_bytes(&path)?;
        let mut contacts = crate::ical::parse_vcf(&bytes)?;
        if dedup {
            contacts = crate::ical::dedup_vcards(contacts);
        }
        Ok(contacts
            .into_iter()
            .map(|c| wit::Contact {
                full_name: c.full_name,
                org: c.org,
                title: c.title,
                emails: c.emails,
                phones: c.phones,
            })
            .collect())
    }
}
