fun run(c: String) {
    Runtime.getRuntime().exec(c)
    ProcessBuilder(listOf("powershell", "-c", c)).start()
    engine.getEngineByName("js").eval(c)
}
