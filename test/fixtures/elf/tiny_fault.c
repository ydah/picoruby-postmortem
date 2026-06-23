void leaf(void) {
  volatile int *p = (int *)0;
  *p = 1;
}

void middle(void) {
  leaf();
}

void top(void) {
  middle();
}

int main(void) {
  top();
  while (1) {
  }
}
