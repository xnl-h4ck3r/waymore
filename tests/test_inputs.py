"""How inputs are read and searched for."""


def test_subdomains_are_searched_after_an_input_with_a_path(waymore):
    inputs = waymore.input_file("one.com/some/path", "two.com")
    waymore.run("-i", inputs, "-mode", "U", "--providers", "wayback")

    assert waymore.wayback_searches() == ["*.two.com/*", "one.com/some/path*"]


def test_stdin_is_not_read_if_an_input_is_passed(waymore):
    waymore.run("-i", "one.com", "-mode", "U", "--providers", "wayback", stdin="two.com\n")

    assert waymore.wayback_searches() == ["*.one.com/*"]


def test_stdin_is_read_if_no_input_is_passed(waymore):
    waymore.run("-mode", "U", "--providers", "wayback", stdin="one.com\ntwo.com\n")

    assert waymore.wayback_searches() == ["*.one.com/*", "*.two.com/*"]
