"""Clipboard editing in the desktop window. Skipped where Tk has no display."""

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

try:
    import tkinter as tk

    _probe = tk.Tk()
    _probe.destroy()
    HAVE_DISPLAY = True
except Exception:
    HAVE_DISPLAY = False

if HAVE_DISPLAY:
    from lockbox.core.kdf import KDFParams
    from lockbox.core.model import Item
    from lockbox.ui.app import LockboxApp
    from lockbox.ui.editing import single_line

    FAST = KDFParams("scrypt", b"0123456789abcdef", {"n": 1024, "r": 8, "p": 1})


@unittest.skipUnless(HAVE_DISPLAY, "needs Tk and a display")
class TestEditing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.app = LockboxApp(os.path.join(cls.dir.name, "vault.lbx"))
        cls.app.withdraw()
        cls.app.vault.create(b"correct horse", FAST)
        cls.first = cls.app.vault.add(Item(title="A", username="ann", password="pässwörd",
                                           url="https://a.example", notes="first note"))
        cls.second = cls.app.vault.add(Item(title="B", username="bob", password="pw-b"))
        cls.app.vault.save()
        cls.app._finish_unlock()

    @classmethod
    def tearDownClass(cls):
        cls.app.vault.lock()
        cls.app.destroy()
        cls.dir.cleanup()

    def setUp(self):
        # Never touch the clipboard of whoever is running the tests.
        self.buffer = None
        helper = self.app.clipboard_helper
        helper._copy_native = helper._copy_tk = helper._copy_command = self._write
        helper.paste = lambda: self.buffer
        self.app._clear_detail()  # drop whatever the last test left unsaved
        self.select(self.first)
        self.app._selection_changed()

    def _write(self, text):
        self.buffer = text
        return True

    def select(self, item):
        self.app.tree.selection_set(item.id)
        self.app.update()

    def paste_into(self, widget, text):
        widget.clipboard_get = lambda: text
        widget.event_generate("<<Paste>>")

    def test_copy_commands(self):
        for command, expected in ((self.app.copy_password, "pässwörd"),
                                  (self.app.copy_username, "ann"),
                                  (self.app.copy_url, "https://a.example"),
                                  (self.app.copy_notes, "first note")):
            command()
            self.assertEqual(self.buffer, expected)

    def test_copy_of_an_empty_field_leaves_the_clipboard_alone(self):
        self.select(self.second)
        self.buffer = "untouched"
        self.app.copy_url()
        self.assertEqual(self.buffer, "untouched")

    def test_ctrl_c_in_a_field_uses_the_timed_clear(self):
        field = self.app.password_field
        field.selection_range(0, "end")
        field.event_generate("<<Copy>>")
        self.assertEqual(self.buffer, "pässwörd")
        self.assertIsNotNone(self.app.clipboard_helper.seconds_until_clear())

    def test_master_password_cannot_be_copied(self):
        self.app.password_var.set("master")
        self.app.password_entry.selection_range(0, "end")
        self.app.password_entry.event_generate("<<Copy>>")
        self.app.password_entry.event_generate("<<Cut>>")
        self.assertIsNone(self.buffer)
        self.assertEqual(self.app.password_var.get(), "master")
        self.app.password_var.set("")

    def test_paste_replaces_selection_and_drops_the_newline(self):
        field = self.app.password_field
        field.selection_range(0, "end")
        self.paste_into(field, "new secret\r\n")
        self.assertEqual(self.app.fields["password"].get(), "new secret")

    def test_cut(self):
        notes = self.app.notes
        notes.tag_add("sel", "1.0", "1.6")
        notes.event_generate("<<Cut>>")
        self.assertEqual((self.buffer, notes.get("1.0", "end-1c")), ("first ", "note"))

    def test_undo_does_not_restore_another_items_notes(self):
        self.select(self.second)
        try:
            self.app.notes.edit_undo()
        except tk.TclError:
            pass  # nothing to undo
        self.assertEqual(self.app.notes.get("1.0", "end-1c"), "")

    def test_multi_line_paste_into_notes_is_kept(self):
        self.app.notes.delete("1.0", "end")
        self.paste_into(self.app.notes, "one\ntwo")
        self.assertEqual(self.app.notes.get("1.0", "end-1c"), "one\ntwo")

    def test_selecting_text_keeps_the_category_and_row(self):
        self.app.fields["title"].set("A")
        self.app.notes.tag_add("sel", "1.0", "end")
        self.app.password_field.selection_range(0, "end")
        self.app.update()
        self.assertEqual(self.app.sidebar_list.curselection(), (0,))
        self.assertEqual(self.app.tree.selection(), (self.first.id,))

    # -- unsaved changes --------------------------------------------------
    def answer(self, choice):
        patcher = mock.patch("lockbox.ui.app.messagebox.askyesnocancel", return_value=choice)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def title(self):
        return self.app.fields["title"].get()

    def test_switching_without_edits_does_not_ask(self):
        ask = self.answer(None)
        self.select(self.second)
        ask.assert_not_called()
        self.assertEqual(self.title(), "B")

    def test_cancel_keeps_the_row_and_the_edits(self):
        ask = self.answer(None)
        self.app.fields["url"].set("edited")
        self.select(self.second)
        ask.assert_called_once()
        self.assertEqual(self.app.tree.selection(), (self.first.id,))
        self.assertEqual(self.app.fields["url"].get(), "edited")

    def test_discard_switches_and_leaves_the_item_alone(self):
        ask = self.answer(False)
        self.app.notes.insert("end", " edited")
        self.select(self.second)
        ask.assert_called_once()
        self.assertEqual(self.title(), "B")
        self.assertEqual(self.app.vault.get(self.first.id).notes, "first note")

    def test_save_switches_to_the_requested_row(self):
        ask = self.answer(True)
        self.addCleanup(setattr, self.first, "folder", "")
        self.app.fields["folder"].set("work")
        self.select(self.second)
        ask.assert_called_once()
        self.assertEqual(self.app.vault.get(self.first.id).folder, "work")
        self.assertEqual(self.title(), "B")
        self.assertEqual(self.app.tree.selection(), (self.second.id,))

    def test_rejected_save_stays(self):
        self.answer(True)
        self.app.fields["totp_secret"].set("not base32 !!!")
        with mock.patch("lockbox.ui.app.messagebox.showerror") as error:
            self.select(self.second)
        error.assert_called_once()
        self.assertEqual(self.title(), "A")

    def test_edits_survive_a_search(self):
        ask = self.answer(None)
        self.app.fields["url"].set("edited")
        self.app.refresh_list()
        self.select(self.first)
        ask.assert_not_called()
        self.assertEqual(self.app.fields["url"].get(), "edited")

    def test_untouched_draft_does_not_ask(self):
        ask = self.answer(None)
        self.app.new_item("note")
        self.select(self.second)
        ask.assert_not_called()
        self.assertEqual(self.title(), "B")

    def test_cancel_stops_new_lock_and_quit(self):
        self.answer(None)
        self.app.fields["url"].set("edited")
        with mock.patch.object(self.app, "destroy") as destroy:
            self.app.new_item()
            self.app.request_lock()
            self.app._quit()
        destroy.assert_not_called()
        self.assertTrue(self.app.vault.unlocked)
        self.assertEqual(self.app.fields["url"].get(), "edited")

    def test_auto_lock_never_waits_for_an_answer(self):
        ask = self.answer(None)
        self.app.fields["url"].set("edited")

        def locked():
            self.app.vault.lock()
            return True

        with mock.patch.object(self.app.vault, "check_autolock", locked), \
                mock.patch.object(self.app, "after"):
            self.app._tick()
        ask.assert_not_called()
        self.assertIn("discarded", self.app.unlock_message.cget("text"))
        self.assertEqual(self.app.fields["url"].get(), "")
        self.app.vault.unlock(b"correct horse")
        type(self).first = next(i for i in self.app.vault.items() if i.title == "A")
        type(self).second = next(i for i in self.app.vault.items() if i.title == "B")
        self.app._finish_unlock()

    def test_single_line(self):
        self.assertEqual(single_line("\nabc\r\n"), "abc")
        self.assertEqual(single_line("a\nb"), "a b")
        self.assertEqual(single_line(" keep spaces "), " keep spaces ")


if __name__ == "__main__":
    unittest.main()
