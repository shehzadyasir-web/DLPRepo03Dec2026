from dlp import uam


def test_uam_labels_cover_endpoint_types():
    assert uam.label("ai_prompt") == "Generative AI prompt or submission"
    assert uam.label("file_copy").startswith("File")