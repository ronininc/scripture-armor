package org.ronininc.scripturearmor.companion
import org.junit.Assert.*
import org.junit.Test
class IndividualReportTest {
    @Test fun reportsOnlyOneObservedFindingAndNoSubmissionClaim() {
        val result = ReadResult(listOf(FileFinding("medium", "fixture-a.txt", 7, "First synthetic observation"), FileFinding("low", "fixture-b.txt", 0, "Second synthetic observation")), 2, 0, emptyList())
        val reports = ToolSandbox.individualReports(result)
        assertEquals(2, reports.size)
        assertTrue(reports[0].contains("fixture-a.txt:7")); assertTrue(reports[0].contains("First synthetic observation")); assertFalse(reports[0].contains("Second synthetic observation"))
        assertTrue(reports[1].contains("line unknown")); assertTrue(reports.all { it.contains("scan-only") && it.contains("unconfirmed observation") && it.contains("No target mutation") })
        assertTrue(ToolSandbox.individualReports(ReadResult(emptyList(),1,0,emptyList())).isEmpty())
    }
}
