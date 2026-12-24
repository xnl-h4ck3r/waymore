"""How inputs are read and searched for."""


def test_subdomains_are_searched_after_an_input_with_a_path(waymore):
    inputs = waymore.input_file("one.com/some/path", "two.com")
    waymore.run("-i", inputs, "-mode", "U", "--providers", "wayback")

    assert waymore.wayback_searches() == ["*.two.com/*", "one.com/some/path*"]
