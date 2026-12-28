"""Unit tests of check_output_writes.py with made-up steps."""

import unittest

import check_output_writes as writes

GROUP = """\
        marker="$(cat /proc/sys/kernel/random/uuid)"
        {
          echo "path<<$marker"
          printf '%s\\n' "$path"
          echo "$marker"
        } >> "$GITHUB_OUTPUT"
"""


def errors(text: str) -> list[str]:
    found, count = writes.check("w.yml", text)
    assert count, "the check saw no write"
    return found


class Check(unittest.TestCase):
    def test_right_writes_pass(self):
        for text in (
            'echo "run=true" >> "$GITHUB_OUTPUT"',
            '- run: echo run=true >> "$GITHUB_ENV"',
            "echo 'cost=$5' >> \"$GITHUB_OUTPUT\"",
            'echo "a=1" >> "$GITHUB_OUTPUT" # a comment',
            'if [ -n "$x" ]; then echo "run=true" >> "$GITHUB_OUTPUT"; fi',
            '# safe-output: a number\necho "n=$n" >> "$GITHUB_OUTPUT"',
            '# safe-output: true or false\nrun: python3 a.py >> "$GITHUB_OUTPUT"',
            GROUP,
            GROUP.replace("$marker", "${marker}"),
        ):
            with self.subTest(text):
                self.assertEqual(errors(text), [])

    def test_a_value_that_can_hold_a_line_break_fails(self):
        for text in (
            'echo "path=$path" >> "$GITHUB_OUTPUT"',
            'echo "path=$path" >> $GITHUB_ENV',
            'echo "path=$path" | tee -a "${GITHUB_OUTPUT}"',
            'echo "path=${{ inputs.path }}" >> "$GITHUB_OUTPUT"',
            'echo "path=`cat f`" >> "$GITHUB_OUTPUT"',
            "echo 'path=${{ inputs.path }}' >> \"$GITHUB_OUTPUT\"",
            "printf 'path=${{ inputs.path }}' >> \"$GITHUB_OUTPUT\"",
            "{\n  echo 'path=${{ inputs.path }}'\n} >> \"$GITHUB_OUTPUT\"",
            'run: python3 a.py >> "$GITHUB_OUTPUT"',
            '# a comment with no reason\necho "n=$n" >> "$GITHUB_OUTPUT"',
            '# safe-output:\necho "n=$n" >> "$GITHUB_OUTPUT"',
            '# safe-output: a number\n\necho "n=$n" >> "$GITHUB_OUTPUT"',
            '{\n  echo "a=1"\n  echo "path=$path"\n} >> "$GITHUB_OUTPUT"',
            '{\n  cat f; echo "a=1"\n} >> "$GITHUB_OUTPUT"',
        ):
            with self.subTest(text):
                self.assertEqual(len(errors(text)), 1, errors(text))

    def test_a_marker_must_be_random_and_end_the_value(self):
        fixed = GROUP.replace("$(cat /proc/sys/kernel/random/uuid)", "EOF")
        self.assertIn("not random", errors(fixed)[0])
        text = GROUP.replace("<<$marker", "<<EOF").replace('"$marker"', '"EOF"')
        self.assertTrue(errors(text))
        text = GROUP.replace('          echo "$marker"\n', "")
        self.assertIn("no line ends", errors(text)[0])

    def test_the_last_marker_of_the_same_step_counts(self):
        random = 'marker="$(cat /proc/sys/kernel/random/uuid)"\n'
        group = "        {" + GROUP.partition("        {")[2]
        step = "      - run: |\n"
        self.assertEqual(errors(f"{step}        {random}{group}"), [])
        for text in (
            f"{step}        {random}        marker=EOF\n{group}",
            f"{step}        {random}        read -r marker < f\n{group}",
            f"{step}        {random}{step}{group}",
            f"{step}        marker=EOF # not /dev/urandom\n{group}",
        ):
            with self.subTest(text):
                self.assertIn("not random", " ".join(errors(text)))
        text = GROUP.replace("          printf", "          marker=EOF\n          printf")
        self.assertIn("changes the marker", errors(text)[0])

    def test_a_form_that_the_check_cannot_read_fails(self):
        for text in (
            'out="$GITHUB_OUTPUT"',
            "FILE: ${{ github.output }}",
            'echo "a=1" > "$GITHUB_OUTPUT"',
            'echo "a=1" >> "$GITHUB_OUTPUT" "$x"',
            'cat <<EOF >> "$GITHUB_OUTPUT"',
            'for x in 1; do\n  echo "a=$x"\ndone >> "$GITHUB_OUTPUT"',
            'echo "a=1" >> "$GITHUB_OUTPUT"; echo "b=$b" >> "$GITHUB_OUTPUT"',
        ):
            with self.subTest(text):
                self.assertEqual(len(errors(text)), 1, errors(text))


if __name__ == "__main__":
    unittest.main()
