# Payment card context in multilingual text

The Windows agent now measures payment card context in Unicode characters, matching the Python detector. In the regression corpus of five positive and four negative synthetic samples, the previous Go detector missed four positive cases. A short non-ASCII phrase could consume the byte-based context window before the detector reached the card keyword.

The tests compare the Python and Go verdicts on the same fixtures and exercise the browser form verdict through the Go native-messaging host. Policy still determines whether a detected value is allowed, reported or blocked.

Deploy the updated Go binaries to the pilot ring and check card-related verdicts and incident evidence before broad promotion. Use the existing signed update rollback to restore the prior agent if needed. No policy schema migration is required.
