"""
Content moderation service.
Handles sanitization of user-generated content.
"""
import bleach


ALLOWED_TAGS = ["b", "i", "u", "em", "strong", "a", "p", "br"]
ALLOWED_ATTRIBUTES = {"a": ["href", "title"]}


def sanitize_content(html_content):
    """
    Sanitizes HTML content by removing potentially dangerous tags.
    """
    return bleach.clean(
        html_content,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        strip=True
    )


def sanitize_plain_text(text):
    """
    Removes all HTML tags from text.
    """
    return bleach.clean(text, tags=[], strip=True)

