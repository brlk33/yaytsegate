"""The sidebar's search: people type a setting's name their own way, in either language."""
import unittest

from ui.settings_area import matches


class Search(unittest.TestCase):
    PLACE = "Браузеры → Геолокация Подмена геолокации"
    PLACE_EN = "Browsers → Location Location spoofing"
    KILL = "Подключение → Kill switch Закрыть интернет, если VPN пропал"

    def test_location_spoofing_is_found(self):
        for query in ("location spoof", "spoof location", "спуф локации", "спуфф локал геопозиции", "геолокация",
                      "подмена места", "местоположение", "gps", "локацию", "Геопозиция"):
            self.assertTrue(matches(query, self.PLACE), query)
            self.assertTrue(matches(query, self.PLACE_EN), query)
            self.assertFalse(matches(query, self.KILL), query)

    def test_other_names(self):
        for query in ("kill switch", "килл свитч", "килсвитч", "kill"):
            self.assertTrue(matches(query, self.KILL), query)
        self.assertTrue(matches("куки", "Удалять cookies"))
        self.assertTrue(matches("фаервол", "Правила брандмауэра"))
        self.assertTrue(matches("тёмная тема", "Основные Тема"))

    def test_nonsense_finds_nothing(self):
        for query in ("абракадабра", "location абракадабра"):
            self.assertFalse(matches(query, self.PLACE), query)


if __name__ == "__main__":
    unittest.main()
