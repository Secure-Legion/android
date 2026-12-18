package com.securelegion.privacy

import org.junit.Assert.*
import org.junit.Test

class CalculationTest {
    @Test fun leadingZeroesStayVisibleAndEditableUntilEquals() {
        val calc = Calculation()
        assertTrue(calc.isEmpty)
        for (entry in listOf("0","00","000","0002","00021","000216")) {
            assertNull(calc.press(entry.last().toString()))
            assertFalse(calc.isEmpty)
            assertEquals(entry,calc.display)
        }
        calc.press("⌫")
        assertEquals("00021",calc.display)
        calc.press("6")
        assertEquals("000216",calc.press("="))
        assertEquals("216",calc.display)
        assertNull(calc.press("="))
        calc.press("0")
        calc.press("⌫")
        assertTrue(calc.isEmpty)
        "012345".forEach { calc.press(it.toString()) }
        assertEquals("012345",calc.display)
        assertEquals("012345",calc.press("="))
    }

    @Test fun editingAndMathCannotSubmitAnOperandAsAPin() {
        val calc = Calculation()
        "0000001".forEach { calc.press(it.toString()) }
        assertNull(calc.press("="))
        "000003+000005=".forEach { assertNull(calc.press(it.toString())) }
        assertEquals("8",calc.display)
        calc.reset()
        repeat(6) { calc.press("0") }
        assertEquals("000000",calc.display)
        assertEquals("000000",calc.press("="))
    }

    @Test fun handoffCases() {
        fun run(keys: List<String>,expected: String,attempts: List<String> = emptyList()) {
            val calc = Calculation()
            assertEquals(keys.toString(),attempts,keys.mapNotNull { calc.press(it) })
            assertEquals(keys.toString(),expected,calc.display)
        }
        run(listOf("0",".","0","5","+","0",".","1","="),"0.15")
        run(listOf("7","±","−","2","="),"-9")
        run(listOf("6","÷","2","=","="),"1.5")
        run(listOf("7","÷","0","="),"Error")
        run(listOf("7","÷","0","=","3","×","5","="),"15")
        run(listOf("2","0","0","+","1","5","%","="),"230")
        run(listOf("9","0","×","1","0","%","="),"9")
        run(listOf("9","8","AC","4","0","⌫","+","1","="),"5")
        run(listOf("2","×","4","+","3","="),"11")
        run(listOf("3","1","2","4","7","8","=","="),"312478",listOf("312478"))
        run(listOf("0","0","0","2","1","6","="),"216",listOf("000216"))
        run(listOf("0","0","0","0","0","0","="),"0",listOf("000000"))
        run(listOf("1","2","3","4","5","6","+","1","="),"123457")
        run(listOf("3","×","1","2","3","4","5","6","="),"370368")
        run(listOf("1","0","0","0","0","×","1","0","=","="),"1000000")
        run(listOf("1","2","3","4","5","6","7","="),"1234567")
        run(listOf("1","2","3",".","4","5","6","="),"123.456")
        run(listOf("1","2","3","4","5","6","±","="),"-123456")
        run(listOf("6","5","4","3","2","1","AC","="),"0")
    }
    @Test fun persistentBackoffSchedule() {
        assertEquals(listOf(0,0,0,0,0,30,60,120,240,480,900,900),(0..11).map(Calculation::delaySeconds))
    }
}
