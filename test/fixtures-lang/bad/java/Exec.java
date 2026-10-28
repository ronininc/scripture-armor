class Exec {
  void run(String c) throws Exception {
    Runtime.getRuntime().exec(c);
    Object o = new ObjectInputStream(in).readObject();
  }
}
