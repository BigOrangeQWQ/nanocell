crate::define_wit_component!(
    EMBEDDED_ICAL_WIT_SOURCE,
    IcalWitComponent,
    "ical-exports",
    "wit/ical.wit"
);

#[cfg(target_os = "wasi")]
use bindings::exports::nanocell::office::ical as wit;
#[cfg(target_os = "wasi")]
use crate::util::{wit_read, wit_write_len};

crate::impl_wit_from!(crate::ical::CalendarEvent => wit::CalendarEvent | e {
    uid, summary, start, end, location, description, rrule, attendees,
});

crate::impl_wit_from!(crate::ical::EventConflict => wit::EventConflict | c {
    first_summary, first_start, second_summary, second_start,
});

crate::impl_wit_from!(crate::ical::VCardContact => wit::Contact | c {
    full_name, org, title, emails, phones,
});

#[cfg(target_os = "wasi")]
impl wit::Guest for IcalWitComponent {
    async fn list_events(path: String) -> Result<Vec<wit::CalendarEvent>, String> {
        Ok(crate::ical::parse_ics(&wit_read(&path)?)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn detect_conflicts(path: String) -> Result<Vec<wit::EventConflict>, String> {
        let events = crate::ical::parse_ics(&wit_read(&path)?)?;
        Ok(crate::ical::detect_conflicts(&events)
            .into_iter()
            .map(Into::into)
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
        let ics = crate::ical::create_ics_event(
            &summary,
            &start,
            end.as_deref(),
            location.as_deref(),
            None,
            &attendees,
        );
        wit_write_len(&output, ics.as_bytes())
    }

    async fn list_contacts(path: String, dedup: bool) -> Result<Vec<wit::Contact>, String> {
        let mut contacts = crate::ical::parse_vcf(&wit_read(&path)?)?;
        if dedup {
            contacts = crate::ical::dedup_vcards(contacts);
        }
        Ok(contacts.into_iter().map(Into::into).collect())
    }
}
