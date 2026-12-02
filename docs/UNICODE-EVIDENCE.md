# Unicode masking in incident summaries

The incident redaction helper masks letters, digits and combining marks from any script in the hidden portion of a sample. The existing visible suffix and separators remain available to analysts. Short samples retain the existing fully masked display.

Deploy with the server release. New incident summaries and device displays use the updated masking. Previously saved summaries retain the redaction applied when they were written. Review existing evidence and exports under the institution's retention policy.

To roll back, redeploy the previous server release. The earlier release masks ASCII letters and digits only. This change requires no migration.
