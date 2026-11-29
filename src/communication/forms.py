from django import forms

from .models import Announcement, ForumThread


class AnnouncementForm(forms.ModelForm):
    class Meta:
        model = Announcement
        fields = ["title", "body"]  # explicit list: author/offering/is_hidden are set by the server
        widgets = {"body": forms.Textarea(attrs={"rows": 6})}
        help_texts = {"body": "Basic formatting (bold, lists, links) is kept; anything else is removed."}


class ThreadForm(forms.ModelForm):
    class Meta:
        model = ForumThread
        fields = ["title", "body"]
        widgets = {"body": forms.Textarea(attrs={"rows": 5})}


class ReplyForm(forms.Form):
    body = forms.CharField(label="Reply", max_length=10_000, widget=forms.Textarea(attrs={"rows": 4}))


class HideForm(forms.Form):
    reason = forms.CharField(max_length=200, label="Reason (recorded in the audit log)")


class _Person(forms.ModelChoiceField):
    def label_from_instance(self, obj):
        return f"{obj.name} ({obj.university_id})"


class MessageForm(forms.Form):
    recipient = _Person(queryset=None, label="To")
    subject = forms.CharField(max_length=200)
    body = forms.CharField(
        label="Message",
        max_length=5000,
        widget=forms.Textarea(attrs={"rows": 6}),
        help_text="Plain text only.",
    )

    def __init__(self, *args, contacts, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["recipient"].queryset = contacts
