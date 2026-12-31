// Synthetic classes for reading Visual C++ decorated names. No game code.
enum Colour { Red, Green };
struct Point { int x, y; };
union Bits { int i; float f; };
template <class T> struct Box { T v; T Get() const { return v; } };
template <class A, class B> struct Pair { A a; B b; int First() { return 1; } };
typedef void (*Callback)(int, char*);

namespace geo {
class Shape {
public:
    Shape();
    virtual ~Shape();
    int GetSides() const;
    void SetSides(int n);
    virtual float Area() const;
    static int Count();
    bool IsRound() const { return round; }
    unsigned char Tag(unsigned short, long) volatile;
    const char* Name() const;
    Point Origin() const;
    Point& Ref(const Point&, Point*);
    Colour Pick(Colour c);
    __int64 Big(unsigned __int64);
    double Mix(float, double, long double);
    void Hook(Callback cb);
    void Fill(int buf[4]);
    void Many(const Shape&, const Shape&, Point, Point, Point);
    Box<int> Boxed(Box<int>, Box<char>);
    Pair<Box<int>, Bits> Dual(Pair<Box<int>, Bits>*);
    int Var(const char*, ...);
    int Probe() const volatile;
    void Many2(int, const Shape&, const Shape&);
    virtual void Hidden(int);
    static const Shape& Instance();
    Shape& operator=(const Shape&);
    bool operator==(const Shape&) const;
    int operator[](int) const;
    int sides, flags;
    static int total;
protected:
    void Guarded(int);
private:
    void Secret();
    bool round;
};
class Circle : public Shape {
public:
    Circle(int r);
    int Radius() const;
    int r;
};
}

int Free(int a, Point* p) { return a + p->x; }
int geo::Shape::total = 0;
int g_counter;
geo::Shape::Shape() : sides(0), flags(0), round(false) {}
geo::Shape::~Shape() {}
int geo::Shape::GetSides() const { return sides; }
void geo::Shape::SetSides(int n) { sides = n; }
float geo::Shape::Area() const { return 0; }
int geo::Shape::Count() { return total; }
unsigned char geo::Shape::Tag(unsigned short, long) volatile { return 0; }
const char* geo::Shape::Name() const { return 0; }
Point geo::Shape::Origin() const { Point p = {0, 0}; return p; }
Point& geo::Shape::Ref(const Point& a, Point* b) { return *b; }
Colour geo::Shape::Pick(Colour c) { return c; }
__int64 geo::Shape::Big(unsigned __int64 v) { return (__int64)v; }
double geo::Shape::Mix(float a, double b, long double c) { return b; }
void geo::Shape::Hook(Callback cb) { cb(1, 0); }
void geo::Shape::Fill(int buf[4]) { buf[0] = 1; }
void geo::Shape::Many(const Shape&, const Shape&, Point, Point, Point) {}
Box<int> geo::Shape::Boxed(Box<int> a, Box<char>) { return a; }
Pair<Box<int>, Bits> geo::Shape::Dual(Pair<Box<int>, Bits>* p) { return *p; }
int geo::Shape::Var(const char*, ...) { return 0; }
int geo::Shape::Probe() const volatile { return 0; }
void geo::Shape::Many2(int, const Shape&, const Shape&) {}
void geo::Shape::Hidden(int) {}
const geo::Shape& geo::Shape::Instance() { static Shape s; return s; }
geo::Shape& geo::Shape::operator=(const Shape&) { return *this; }
bool geo::Shape::operator==(const Shape&) const { return true; }
int geo::Shape::operator[](int) const { return 0; }
void geo::Shape::Guarded(int) {}
void geo::Shape::Secret() {}
geo::Circle::Circle(int r_) : r(r_) {}
int geo::Circle::Radius() const { return r; }
void* operator new(unsigned int n) { return 0; }
void operator delete(void* p) {}
int UseAll()
{
    geo::Shape s;
    geo::Circle c(2);
    Box<int> b;
    return s.GetSides() + c.Radius() + b.Get() + s.IsRound() + Free(1, 0);
}
