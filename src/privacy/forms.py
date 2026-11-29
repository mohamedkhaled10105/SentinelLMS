from django import forms

from .models import DataSubjectRequest, PersonalDataBreach

DT = {"widget": forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M")}


class RequestForm(forms.Form):
    type = forms.ChoiceField(choices=DataSubjectRequest.Type.choices, label="What would you like?")
    details = forms.CharField(
        required=False,
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text="For a correction, say what is wrong. For an objection, say which processing.",
    )


class ResolveForm(forms.Form):
    resolution = forms.CharField(
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 3}),
        label="What was done, or why it was refused",
    )


class CodeForm(forms.Form):
    code = forms.CharField(
        max_length=10,
        label="Code from your authenticator app",
        widget=forms.TextInput(attrs={"autocomplete": "one-time-code"}),
    )


class BreachForm(forms.ModelForm):
    class Meta:
        model = PersonalDataBreach
        fields = ["title", "description", "data_categories", "people_affected", "risk", "detected_at"]
        widgets = {"description": forms.Textarea(attrs={"rows": 4}), "detected_at": DT["widget"]}
        help_texts = {"detected_at": "UTC. The 72-hour notification clock starts here."}


class BreachUpdateForm(forms.ModelForm):
    class Meta:
        model = PersonalDataBreach
        fields = [
            "risk",
            "containment",
            "contained_at",
            "authority_notified_at",
            "people_notified_at",
            "decision",
            "closed_at",
        ]
        widgets = {
            "containment": forms.Textarea(attrs={"rows": 3}),
            "decision": forms.Textarea(attrs={"rows": 3}),
            "contained_at": DT["widget"],
            "authority_notified_at": DT["widget"],
            "people_notified_at": DT["widget"],
            "closed_at": DT["widget"],
        }
        labels = {"authority_notified_at": "Authority (PDPC / ICO) notified at"}

    def clean(self):
        data = super().clean()
        if data.get("closed_at") and not (data.get("decision") or "").strip():
            self.add_error("decision", "Record the decision before closing the breach.")
        notified = data.get("authority_notified_at")
        if notified and notified < self.instance.detected_at:
            self.add_error("authority_notified_at", "Cannot be before the breach was detected.")
        return data
