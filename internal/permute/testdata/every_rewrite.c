/* Made for the test: every rewrite of permute and the solve kinds applies somewhere here. */
const int table_a[2] = {1, 2};
const int first = 3;
const int second = 0x1f;

static int pick(int a, short b);

static int pick(int a, short b)
{
    return a + b;
}

int whole(int *list, struct Item *item, int count, int limit)
{
    int i;
    int total = 0;
    int left = 31;
    short small = count;
    unsigned int wide = limit;

    total = total + count;
    left = left * 2;
    i++;
    total += 1;
    while (count < limit) {
        count++;
        total = total ^ limit;
    }
    for (i = 0; i < count; i++) {
        list[i] = total;
        item->next = left;
    }
    for (i = 4; i >= left; ++i) {
        total = list[i] + left;
    }
    if (total == left) {
        return pick(total, small);
    }
    wide = count & limit;
    small = left | total;
    return pick(left, small);
}
