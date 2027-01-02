package dev.veilcord.manager

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

class ManagerStringsTest {
    @Test
    fun resolvesAutoLanguageFromLocale() {
        assertEquals(ManagerStrings.RU, ManagerStrings.resolve(AppLanguage.AUTO, Locale("ru", "RU")))
        assertEquals(ManagerStrings.EN, ManagerStrings.resolve(AppLanguage.AUTO, Locale.US))
        assertEquals(ManagerStrings.RU, ManagerStrings.resolve(AppLanguage.RU, Locale.US))
        assertEquals(ManagerStrings.EN, ManagerStrings.resolve(AppLanguage.EN, Locale("ru", "RU")))
    }

    @Test
    fun splitsCountFormatsSingularAndPlural() {
        assertTrue(ManagerStrings.EN.splitsCount(1).contains("1"))
        assertTrue(ManagerStrings.RU.splitsCount(3).contains("3"))
    }
}
